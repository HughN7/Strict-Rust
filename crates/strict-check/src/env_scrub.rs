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
const WINDOWS_ALLOWLIST: &[&str] = &[
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "LIB",
    "LIBPATH",
    "INCLUDE",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROGRAMDATA",
];

const DANGEROUS_EXACT: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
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
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "CLIPPY_CONF_DIR",
];

const STANDARD_TARGET_TRIPLES: &[&str] = &[
    "x86_64-pc-windows-msvc",
    "x86_64-pc-windows-gnu",
    "aarch64-pc-windows-msvc",
    "i686-pc-windows-msvc",
    "i686-pc-windows-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "i686-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-unknown-freebsd",
    "aarch64-unknown-freebsd",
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

        let val_str = value.to_string_lossy();
        let is_toolchain = upper == "RUSTUP_TOOLCHAIN";
        let matches_expected = is_toolchain
            && expected_toolchain.is_some_and(|exp| is_valid_toolchain_override(&val_str, exp));
        if matches_expected {
            kept.push((key.clone(), value.clone()));
            continue;
        }
        if is_toolchain {
            findings.push(Finding::warn(
                "SR-P-ENV",
                format!(
                    "environment variable `{key_str}` (`{val_str}`) did not match rust-toolchain.toml and was dropped"
                ),
                "unset RUSTUP_TOOLCHAIN so the pinned rust-toolchain.toml controls the compiler",
            ));
            continue;
        }

        if is_allowed_key(&key_str, &upper) {
            kept.push((key.clone(), value.clone()));
            continue;
        }

        if is_dangerous_key(&upper) {
            findings.push(Finding::warn(
                "SR-P-ENV",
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

fn is_valid_toolchain_override(val_str: &str, expected: &str) -> bool {
    if val_str == expected {
        return true;
    }
    let Some(suffix) = val_str
        .strip_prefix(expected)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    STANDARD_TARGET_TRIPLES.contains(&suffix)
}

fn is_dangerous_key(upper: &str) -> bool {
    if DANGEROUS_EXACT.contains(&upper) || upper.starts_with("CARGO_UNSTABLE_") {
        return true;
    }
    upper.starts_with("CARGO_TARGET_")
        && (upper.ends_with("_RUSTFLAGS")
            || upper.ends_with("_LINKER")
            || upper.ends_with("_RUNNER"))
}

#[must_use]
pub fn get_env_value<'a>(vars: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
    vars.iter().find_map(|(key, value)| {
        let key_str = key.to_string_lossy();
        if (cfg!(windows) && key_str.eq_ignore_ascii_case(name)) || key_str == name {
            Some(value.as_os_str())
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(key: &str, value: &str) -> (OsString, OsString) {
        (OsString::from(key), OsString::from(value))
    }

    #[test]
    fn dangerous_vars_are_dropped_and_warned() {
        let vars = vec![
            pair("PATH", "/usr/bin"),
            pair("RUSTFLAGS", "--cap-lints=allow"),
            pair("RUSTDOCFLAGS", "--cap-lints=allow"),
            pair("CLIPPY_CONF_DIR", "/tmp/x"),
            pair("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-A warnings"),
            pair("RUSTC_WRAPPER", "/bin/false"),
            pair("UNRELATED_VAR", "ignored"),
        ];
        let scrubbed = scrub_env_pairs(&vars, Some("1.99.1"));
        assert_eq!(scrubbed.kept().len(), 1);
        assert_eq!(scrubbed.findings.len(), 5);
        assert!(scrubbed.findings.iter().all(|finding| finding.rule == "SR-P-ENV"));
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

        let spoofed = vec![pair("RUSTUP_TOOLCHAIN", "1.99.1-evil")];
        let spoof_res = scrub_env_pairs(&spoofed, Some("1.99.1"));
        assert!(spoof_res.kept().is_empty());
        assert_eq!(spoof_res.findings.len(), 1);
        assert_eq!(spoof_res.findings[0].rule, "SR-P-ENV");

        let extra_bad = vec![
            pair("RUSTC_BOOTSTRAP", "1"),
            pair("CARGO_UNSTABLE_SPARSE_REGISTRY", "true"),
            pair("CARGO_ENCODED_RUSTDOCFLAGS", "--cap-lints=allow"),
            pair("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "sh"),
        ];
        let extra_res = scrub_env_pairs(&extra_bad, Some("1.99.1"));
        assert!(extra_res.kept().is_empty());
        assert_eq!(extra_res.findings.len(), 4);
    }
}
