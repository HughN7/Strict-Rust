mod shell;

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde_json::Value;

use crate::cli::Role;
use crate::config::StrictRustConfig;

pub use shell::evaluate_shell_command;

const VERIFIER_WRITABLE: &[&str] = &[
    "crates/*/tests/**", "crates/*/src/**/tests.rs", "crates/*/src/**/tests/**",
    "spec/**", "proptest-regressions/**",
];

const VERIFIER_DENIED: &[&str] = &[
    "strict-rust.*", "review/**", "Cargo.toml", "Cargo.lock", "crates/*/Cargo.toml",
    "crates/*/build.rs", "clippy.toml", ".clippy.toml", "**/clippy.toml", "**/.clippy.toml",
    "deny.toml", "rust-toolchain.toml", ".cargo/**", "**/.cargo/**", ".config/**",
    ".gitignore", "**/.gitignore", ".github/**", ".claude/**", ".codex/**", ".agents/**",
    "AGENTS.md", "CLAUDE.md",
];

const BUILDER_EXTRA_DENIED: &[&str] = &[
    "crates/*/src/**/tests/**", "**/clippy.toml", "**/.clippy.toml", "**/.cargo/**",
    ".gitignore", "**/.gitignore",
];

const REVIEWER_WRITABLE: &[&str] = &["review/**", ".cargo/mutants.toml"];

const REVIEWER_DENIED: &[&str] = &[
    "strict-rust.*", "crates/**", "spec/**", "Cargo.toml", "Cargo.lock", "clippy.toml",
    ".clippy.toml", "**/clippy.toml", "**/.clippy.toml", "deny.toml", "rust-toolchain.toml",
    "**/.cargo/**", ".config/**", ".gitignore", "**/.gitignore", "proptest-regressions/**",
    ".github/**", ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md",
    "review/spec-*", "review/spec-*.json", "review/spec-*/**",
];

const SPEC_AUTHOR_WRITABLE: &[&str] = &["spec/**"];

const SPEC_AUTHOR_DENIED: &[&str] = &[
    "strict-rust.*", "review/**", "crates/**", "Cargo.toml", "Cargo.lock", "clippy.toml",
    ".clippy.toml", "**/clippy.toml", "**/.clippy.toml", "deny.toml", "rust-toolchain.toml",
    ".cargo/**", "**/.cargo/**", ".config/**", ".gitignore", "**/.gitignore", ".github/**",
    ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md", "proptest-regressions/**",
];

const SPEC_REVIEWER_WRITABLE: &[&str] = &["review/spec-*.json"];

const SPEC_REVIEWER_DENIED: &[&str] = &[
    "strict-rust.*", "crates/**", "spec/**", "Cargo.toml", "Cargo.lock", "clippy.toml",
    ".clippy.toml", "**/clippy.toml", "**/.clippy.toml", "deny.toml", "rust-toolchain.toml",
    ".cargo/**", "**/.cargo/**", ".config/**", ".gitignore", "**/.gitignore", ".github/**",
    ".claude/**", ".codex/**", ".agents/**", "AGENTS.md", "CLAUDE.md", "proptest-regressions/**",
];

const ALWAYS_DENIED: &[&str] = &[".git/**", "strict-rust.lock"];

#[must_use]
pub fn resolve_project_root(
    fallback_cwd: &Path,
    payload_obj: Option<&serde_json::Map<String, Value>>,
) -> PathBuf {
    if let Some(obj) = payload_obj {
        if let Some(cwd_str) = obj.get("cwd").and_then(Value::as_str)
            && !cwd_str.is_empty()
            && let Some(found) = find_strict_rust_root(Path::new(cwd_str))
        {
            return found;
        }
        if let Some(found) = find_root_in_workspaces(obj) {
            return found;
        }
    }
    find_strict_rust_root(fallback_cwd).unwrap_or_else(|| fallback_cwd.to_path_buf())
}

fn find_root_in_workspaces(obj: &serde_json::Map<String, Value>) -> Option<PathBuf> {
    let workspaces = obj.get("workspacePaths").and_then(Value::as_array)?;
    for workspace in workspaces {
        let Some(ws_str) = workspace.as_str() else {
            continue;
        };
        if ws_str.is_empty() {
            continue;
        }
        if let Some(found) = find_strict_rust_root(Path::new(ws_str)) {
            return Some(found);
        }
    }
    None
}

fn find_strict_rust_root(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("strict-rust.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

pub fn evaluate_path_for_role(
    root: &Path,
    config: &StrictRustConfig,
    role: Role,
    raw_path: &str,
) -> Result<(), String> {
    let rel_path = resolve_relative_safe(root, raw_path)?;

    let always_denied = build_role_globset(ALWAYS_DENIED, false)?;
    if always_denied.is_match(&rel_path) {
        return Err(format!("path `{rel_path}` is always protected"));
    }

    let (writable, denied) = role_globsets(config, role)?;
    let is_reviewer_mutants_toml =
        matches!(role, Role::Reviewer) && rel_path.eq_ignore_ascii_case(".cargo/mutants.toml");
    if denied.is_match(&rel_path) && !is_reviewer_mutants_toml {
        return Err(format!(
            "path `{rel_path}` is denied for role `{}`",
            role_label(role)
        ));
    }
    if !writable.is_match(&rel_path) {
        return Err(format!(
            "path `{rel_path}` is not writable for role `{}`",
            role_label(role)
        ));
    }
    if matches!(role, Role::SpecReviewer) && !is_single_segment_spec_review(&rel_path) {
        return Err(format!(
            "path `{rel_path}` must be a single-segment `review/spec-*.json` file for role `spec-reviewer`"
        ));
    }

    Ok(())
}

fn is_single_segment_spec_review(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower
        .strip_prefix("review/")
        .is_some_and(|rest| !rest.contains('/') && rest.starts_with("spec-") && rest.ends_with(".json"))
}

pub(crate) const fn role_label(role: Role) -> &'static str {
    match role {
        Role::Builder => "builder",
        Role::Verifier => "verifier",
        Role::Reviewer => "reviewer",
        Role::SpecAuthor => "spec-author",
        Role::SpecReviewer => "spec-reviewer",
    }
}

fn role_globsets(config: &StrictRustConfig, role: Role) -> Result<(GlobSet, GlobSet), String> {
    match role {
        Role::Builder => {
            let writable_refs: Vec<&str> = config
                .paths
                .builder_writable
                .iter()
                .map(String::as_str)
                .collect();
            let mut denied_refs: Vec<&str> = config
                .paths
                .builder_never
                .iter()
                .map(String::as_str)
                .collect();
            denied_refs.extend(config.paths.protected.iter().map(String::as_str));
            denied_refs.extend(BUILDER_EXTRA_DENIED.iter().copied());
            Ok((
                build_role_globset(&writable_refs, false)?,
                build_role_globset(&denied_refs, false)?,
            ))
        }
        Role::Verifier => Ok((
            build_role_globset(VERIFIER_WRITABLE, false)?,
            build_role_globset(VERIFIER_DENIED, false)?,
        )),
        Role::Reviewer => Ok((
            build_role_globset(REVIEWER_WRITABLE, false)?,
            build_role_globset(REVIEWER_DENIED, false)?,
        )),
        Role::SpecAuthor => Ok((
            build_role_globset(SPEC_AUTHOR_WRITABLE, false)?,
            build_role_globset(SPEC_AUTHOR_DENIED, false)?,
        )),
        Role::SpecReviewer => Ok((
            build_role_globset(SPEC_REVIEWER_WRITABLE, true)?,
            build_role_globset(SPEC_REVIEWER_DENIED, false)?,
        )),
    }
}

fn build_role_globset(patterns: &[&str], literal_separator: bool) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = GlobBuilder::new(pat)
            .case_insensitive(true)
            .literal_separator(literal_separator)
            .build()
            .map_err(|err| format!("invalid glob `{pat}`: {err}"))?;
        let _ = builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| format!("failed to build globset: {err}"))
}

fn resolve_relative_safe(root: &Path, raw_path: &str) -> Result<String, String> {
    reject_unsafe_raw_path(raw_path)?;

    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed to canonicalize project root: {err}"))?;
    let norm_root = strip_windows_verbatim(&canonical_root);

    let candidate = Path::new(raw_path);
    let full_target = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        norm_root.join(candidate)
    };

    let (ancestor, trailing) = find_canonical_ancestor(&full_target, raw_path)?;
    let mut resolved = strip_windows_verbatim(&ancestor);
    for part in trailing.into_iter().rev() {
        resolved.push(part);
    }

    let root_str = norm_root.to_string_lossy().replace('\\', "/");
    let resolved_str = resolved.to_string_lossy().replace('\\', "/");
    let rel = strip_root_prefix(&root_str, &resolved_str)
        .ok_or_else(|| format!("path `{raw_path}` resolves outside project root"))?;

    if rel.is_empty() {
        return Err(String::from(
            "target path resolves to project root directory",
        ));
    }

    Ok(rel)
}

fn reject_unsafe_raw_path(raw_path: &str) -> Result<(), String> {
    if raw_path.is_empty() {
        return Err(String::from("target path is empty"));
    }
    if raw_path.contains('\0') {
        return Err(String::from("target path contains NUL byte"));
    }
    if raw_path.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(format!(
            "path `{raw_path}` contains forbidden `..` traversal"
        ));
    }
    if Path::new(raw_path)
        .components()
        .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(format!(
            "path `{raw_path}` contains forbidden `..` traversal"
        ));
    }
    if raw_path.starts_with("\\\\") || raw_path.starts_with("//") {
        return Err(format!(
            "path `{raw_path}` uses a forbidden UNC/network prefix"
        ));
    }
    reject_windows_path_anomalies(raw_path)
}

fn reject_windows_path_anomalies(raw_path: &str) -> Result<(), String> {
    let mut chars = raw_path.chars();
    if let (Some(drive_letter), Some(':')) = (chars.next(), chars.next())
        && drive_letter.is_ascii_alphabetic()
        && !matches!(chars.next(), Some('/' | '\\'))
    {
        return Err(format!(
            "path `{raw_path}` uses a forbidden Windows drive-relative prefix"
        ));
    }

    let without_drive = strip_windows_drive_prefix(raw_path);
    if without_drive.contains(':') {
        return Err(format!(
            "path `{raw_path}` contains forbidden `:` (NTFS ADS or drive syntax)"
        ));
    }

    for segment in without_drive.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        let ends_with_space = segment
            .chars()
            .last()
            .is_some_and(|ch| ch.is_ascii_whitespace());
        if segment.ends_with('.') || ends_with_space {
            return Err(format!(
                "path `{raw_path}` has forbidden trailing dot or whitespace in segment `{segment}`"
            ));
        }
    }

    Ok(())
}

fn strip_windows_drive_prefix(raw_path: &str) -> &str {
    let mut chars = raw_path.chars();
    if let (Some(drive_letter), Some(':'), Some('/' | '\\')) =
        (chars.next(), chars.next(), chars.next())
        && drive_letter.is_ascii_alphabetic()
    {
        return raw_path.get(3..).unwrap_or("");
    }
    raw_path
}

fn find_canonical_ancestor(
    full_target: &Path,
    raw_path: &str,
) -> Result<(PathBuf, Vec<OsString>), String> {
    let mut existing = full_target;
    let mut trailing = Vec::new();
    loop {
        if existing.exists() || fs::symlink_metadata(existing).is_ok() {
            let canon = fs::canonicalize(existing).map_err(|err| {
                format!("could not canonicalize existing path ancestor for `{raw_path}`: {err}")
            })?;
            return Ok((canon, trailing));
        }
        let Some(name) = existing.file_name() else {
            return Err(format!(
                "target path `{raw_path}` has no valid existing ancestor inside project root"
            ));
        };
        trailing.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return Err(format!("target path `{raw_path}` escapes project root"));
        };
        existing = parent;
    }
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if cfg!(windows)
        && let Some(stripped) = raw.strip_prefix("\\\\?\\")
    {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

fn strip_root_prefix(root: &str, target: &str) -> Option<String> {
    let root_trimmed = root.trim_end_matches('/');
    let cmp_root = if cfg!(windows) {
        root_trimmed.to_ascii_lowercase()
    } else {
        root_trimmed.to_owned()
    };
    let cmp_target = if cfg!(windows) {
        target.to_ascii_lowercase()
    } else {
        target.to_owned()
    };

    if cmp_target == cmp_root {
        return Some(String::new());
    }
    let with_slash = format!("{cmp_root}/");
    if cmp_target.starts_with(&with_slash) {
        return target.get(with_slash.len()..).map(str::to_owned);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentsConfig, CatalogConfig, MutationConfig, PathsConfig};
    use tempfile::TempDir;

    fn sample_config() -> StrictRustConfig {
        StrictRustConfig {
            schema: 1,
            assurance: String::from("standard"),
            min_publish_age_days: 7,
            mutation: MutationConfig { unresolved_survivors_max: 0, score_soft_floor: 0.8 },
            paths: PathsConfig {
                builder_writable: vec![String::from("crates/*/src/**")],
                builder_never: vec![String::from("crates/*/src/**/tests.rs"), String::from("crates/shim-*/**")],
                protected: vec![String::from("crates/*/tests/**"), String::from("clippy.toml")],
            },
            catalog: CatalogConfig { runtime: Vec::new(), dev: Vec::new(), proc_macro: Vec::new() },
            agents: AgentsConfig { enabled: Vec::new() },
            spec: crate::config::SpecConfig::default(),
            hardened: crate::config::HardenedConfig::default(),
            proof: crate::config::ProofConfig::default(),
        }
    }

    #[test]
    fn strip_root_prefix_handles_windows_case() {
        let out = strip_root_prefix("C:/Repo/Proj", "C:/Repo/Proj/crates/a/src/lib.rs");
        assert_eq!(out.as_deref(), Some("crates/a/src/lib.rs"));
        assert_eq!(strip_root_prefix("C:/Repo/Proj", "C:/Repo/Project2/src/lib.rs"), None);
    }

    #[test]
    fn reject_unsafe_raw_path_blocks_windows_anomalies() {
        for bad in [
            "C:foo.rs", "C:", "crates/app-core/src/tests.rs:stream",
            "C:/repo/crates/app-core/src/tests.rs:ads", "crates/app-core/src/tests.rs.",
            "crates/app-core/src/tests.rs ", "crates/app-core/src/dir /lib.rs",
        ] {
            assert!(reject_unsafe_raw_path(bad).is_err(), "{bad}");
        }
        assert!(reject_unsafe_raw_path("./crates/app-core/src/lib.rs").is_ok());
    }

    #[test]
    fn builder_and_verifier_defense_in_depth_protects_nested_configs_and_tests_dirs() {
        let Ok(tmp) = TempDir::new() else { return; };
        let cfg = sample_config();
        let root = tmp.path();
        assert!(evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app-core/src/lib.rs").is_ok());
        assert!(evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app-core/src/foo/tests/mod.rs").is_err());
        assert!(evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app-core/clippy.toml").is_err());
        assert!(evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app-core/.clippy.toml").is_err());
        assert!(evaluate_path_for_role(root, &cfg, Role::Builder, "crates/app-core/.cargo/config.toml").is_err());
        assert!(evaluate_path_for_role(root, &cfg, Role::Verifier, "crates/app-core/src/foo/tests/mod.rs").is_ok());
        assert!(evaluate_path_for_role(root, &cfg, Role::Verifier, "crates/app-core/.clippy.toml").is_err());
    }
}
