use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::output::Finding;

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
    "PATH",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "LINK",
    "_LINK_",
];

pub(super) fn check_nextest_config(root: &Path, findings: &mut Vec<Finding>) {
    let config_dir = root.join(".config");
    if let Ok(meta) = fs::symlink_metadata(&config_dir)
        && meta.file_type().is_symlink()
    {
        findings.push(
            Finding::error(
                "SR-P-CARGO-CONFIG",
                "symlinked `.config` directory is forbidden inside the repository",
                "replace `.config` with a regular directory or remove it",
            )
            .with_file(".config"),
        );
        return;
    }
    let nextest_path = config_dir.join("nextest.toml");
    let Ok(meta) = fs::symlink_metadata(&nextest_path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        findings.push(
            Finding::error(
                "SR-P-CARGO-CONFIG",
                "symlinked `.config/nextest.toml` is forbidden inside the repository",
                "replace `.config/nextest.toml` with a regular file or remove it",
            )
            .with_file(".config/nextest.toml"),
        );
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
    check_nextest_table(&parsed, findings);
}

fn check_nextest_table(parsed: &toml::Value, findings: &mut Vec<Finding>) {
    if parsed
        .get("experimental")
        .and_then(toml::Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        findings.push(
            Finding::error(
                "SR-P-CARGO-CONFIG",
                "`.config/nextest.toml` enables forbidden `experimental` features (such as wrapper scripts)",
                "remove `experimental` from `.config/nextest.toml`",
            )
            .with_file(".config/nextest.toml"),
        );
    }
    if parsed.get("scripts").is_some() {
        findings.push(
            Finding::error(
                "SR-P-CARGO-CONFIG",
                "`.config/nextest.toml` defines forbidden `[scripts]` entries",
                "remove `[scripts]` from `.config/nextest.toml` so tests cannot be wrapped or faked",
            )
            .with_file(".config/nextest.toml"),
        );
    }
    let Some(profiles) = parsed.get("profile").and_then(toml::Value::as_table) else {
        return;
    };
    for (name, profile) in profiles {
        check_nextest_profile(name, profile, findings);
    }
}

fn check_nextest_profile(name: &str, profile: &toml::Value, findings: &mut Vec<Finding>) {
    let Some(tbl) = profile.as_table() else {
        return;
    };
    for key in [
        "default-filter",
        "scripts",
        "setup-scripts",
        "wrapper-script",
        "run-wrapper",
    ] {
        if tbl.contains_key(key) {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("`.config/nextest.toml` sets forbidden `profile.{name}.{key}`"),
                    "remove filtering and wrapper script overrides from `.config/nextest.toml`",
                )
                .with_file(".config/nextest.toml"),
            );
        }
    }
}

pub(super) fn check_external_cargo_configs(root: &Path, findings: &mut Vec<Finding>) {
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
        || upper.starts_with("CARGO_ALIAS_")
        || upper.starts_with("CARGO_SOURCE_")
        || upper.starts_with("CARGO_PATCH_")
        || upper.starts_with("CARGO_REGISTRIES_")
        || upper.starts_with("CARGO_HOST_")
        || upper.starts_with("CARGO_HTTP_")
        || upper.starts_with("CARGO_NET_")
        || upper.starts_with("CARGO_NEXTEST_")
        || upper.starts_with("NEXTEST_")
        || upper.starts_with("CARGO_MUTANTS_")
    {
        return true;
    }
    upper.starts_with("CARGO_TARGET_")
        && (upper.ends_with("_RUSTFLAGS")
            || upper.ends_with("_RUSTDOCFLAGS")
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
        for forbidden in ["rustflags", "rustdocflags", "linker", "runner"]
            .into_iter()
            .filter(|key| table.contains_key(*key))
        {
            findings.push(
                Finding::error(
                    "SR-P-CARGO-CONFIG",
                    format!("external cargo config sets forbidden key `target.{triple}.{forbidden}`"),
                    "remove target rustflags/rustdocflags/linker/runner overrides from ancestor and CARGO_HOME cargo configs",
                )
                .with_file(display_path.to_owned()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_cargo_config_env_table_is_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = tmp.path().join("config.toml");
        fs::write(
            &cfg,
            "[env]\nclippy_conf_dir = \"/tmp/evil\"\nRUSTDOCFLAGS = \"--cap-lints=allow\"\nCARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = \"evil\"\nPATH = \"/tmp/fake\"\nLD_PRELOAD = \"/tmp/hook.so\"\nNEXTEST_PROFILE = \"skip\"\n",
        )
        .expect("write config");
        let mut findings = Vec::new();
        check_external_cargo_config(&cfg, &mut findings);
        assert_eq!(findings.len(), 6);
        assert!(findings.iter().all(|finding| finding.rule == "SR-P-CARGO-CONFIG"));
    }
}
