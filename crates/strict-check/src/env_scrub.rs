use std::env;
use std::ffi::{OsStr, OsString};
use std::process::Command;

use crate::output::Finding;

const BASE_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
];

#[cfg(windows)]
const WINDOWS_ALLOWLIST: &[&str] = &["SYSTEMROOT", "PATHEXT", "COMSPEC", "LIB", "LIBPATH", "INCLUDE"];

const DANGEROUS_EXACT: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CLIPPY_CONF_DIR",
];

#[derive(Debug, Clone)]
pub struct ScrubbedEnv {
    kept: Vec<(OsString, OsString)>,
    pub findings: Vec<Finding>,
}

impl ScrubbedEnv {
    pub fn apply_to_command(&self, cmd: &mut Command) {
        cmd.env_clear();
        for (key, value) in &self.kept {
            cmd.env(key, value);
        }
    }

    #[must_use]
    pub fn kept(&self) -> &[(OsString, OsString)] {
        &self.kept
    }
}

#[must_use]
pub fn scrub_current_env(expected_toolchain: Option<&str>) -> ScrubbedEnv {
    let vars: Vec<(OsString, OsString)> = env::vars_os().collect();
    scrub_env_pairs(&vars, expected_toolchain)
}

#[must_use]
pub fn scrub_env_pairs(
    vars: &[(OsString, OsString)],
    expected_toolchain: Option<&str>,
) -> ScrubbedEnv {
    let mut kept = Vec::new();
    let mut findings = Vec::new();

    for (key, value) in vars {
        let key_str = key.to_string_lossy();
        let upper = key_str.to_ascii_uppercase();

        if upper == "RUSTUP_TOOLCHAIN" {
            let val_str = value.to_string_lossy();
            let matches_expected = expected_toolchain.is_some_and(|exp| {
                val_str == exp || val_str.starts_with(&format!("{exp}-"))
            });
            if matches_expected {
                kept.push((key.clone(), value.clone()));
            } else {
                findings.push(Finding::warn(
                    "SR-P-ENV",
                    None,
                    None,
                    None,
                    format!(
                        "environment variable `{key_str}` (`{val_str}`) did not match rust-toolchain.toml and was dropped"
                    ),
                    "unset RUSTUP_TOOLCHAIN so the pinned rust-toolchain.toml controls the compiler",
                ));
            }
            continue;
        }

        if is_allowed_key(&key_str, &upper) {
            kept.push((key.clone(), value.clone()));
            continue;
        }

        if is_dangerous_key(&upper) {
            findings.push(Finding::warn(
                "SR-P-ENV",
                None,
                None,
                None,
                format!("environment variable `{key_str}` was set and neutralized"),
                "remove compiler/cargo override environment variables from the environment",
            ));
        }
    }

    ScrubbedEnv { kept, findings }
}

fn is_allowed_key(key: &str, upper: &str) -> bool {
    if cfg!(windows) {
        if BASE_ALLOWLIST.contains(&upper) {
            return true;
        }
        #[cfg(windows)]
        if WINDOWS_ALLOWLIST.contains(&upper) {
            return true;
        }
        false
    } else {
        BASE_ALLOWLIST.contains(&key)
    }
}

fn is_dangerous_key(upper: &str) -> bool {
    if DANGEROUS_EXACT.contains(&upper) {
        return true;
    }
    if upper.starts_with("CARGO_TARGET_")
        && (upper.ends_with("_RUSTFLAGS") || upper.ends_with("_LINKER"))
    {
        return true;
    }
    false
}

#[must_use]
pub fn get_env_value<'a>(vars: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
    vars.iter().find_map(|(k, v)| {
        let key_str = k.to_string_lossy();
        if (cfg!(windows) && key_str.eq_ignore_ascii_case(name)) || key_str == name {
            Some(v.as_os_str())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(k: &str, v: &str) -> (OsString, OsString) {
        (OsString::from(k), OsString::from(v))
    }

    #[test]
    fn dangerous_vars_are_dropped_and_warned() {
        let vars = vec![
            pair("PATH", "/usr/bin"),
            pair("RUSTFLAGS", "--cap-lints=allow"),
            pair("CLIPPY_CONF_DIR", "/tmp/x"),
            pair("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-A warnings"),
            pair("RUSTC_WRAPPER", "/bin/false"),
            pair("UNRELATED_VAR", "ignored"),
        ];
        let scrubbed = scrub_env_pairs(&vars, Some("1.99.1"));
        assert_eq!(scrubbed.kept().len(), 1);
        assert_eq!(scrubbed.findings.len(), 4);
        assert!(scrubbed.findings.iter().all(|f| f.rule == "SR-P-ENV"));
    }

    #[test]
    fn rustup_toolchain_kept_only_when_matching() {
        let vars = vec![pair("RUSTUP_TOOLCHAIN", "1.99.1-x86_64-pc-windows-msvc")];
        let ok = scrub_env_pairs(&vars, Some("1.99.1"));
        assert_eq!(ok.kept().len(), 1);
        assert!(ok.findings.is_empty());

        let bad = scrub_env_pairs(&vars, Some("1.97.0"));
        assert!(bad.kept().is_empty());
        assert_eq!(bad.findings.len(), 1);
        assert_eq!(bad.findings[0].rule, "SR-P-ENV");
    }
}
