use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
use crate::env_scrub::{ScrubbedEnv, get_env_value};
use crate::output::Finding;

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Debug, Clone)]
pub struct DepsSummary {
    pub findings: Vec<Finding>,
    pub outside_catalog: usize,
    pub too_new: usize,
}

#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<LockPackage>,
}

#[derive(Debug, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IndexEntry {
    pub vers: String,
    pub pubtime: Option<String>,
    #[serde(default)]
    pub yanked: bool,
}

#[must_use]
pub fn check_dependencies(
    root: &Path,
    config: &StrictRustConfig,
    env: &ScrubbedEnv,
    now_secs: u64,
    ci: bool,
) -> DepsSummary {
    let mut findings = Vec::new();
    let mut outside_catalog: usize = 0;
    let mut too_new: usize = 0;

    let runtime_allowed: BTreeSet<&str> = config
        .catalog
        .runtime
        .iter()
        .chain(config.catalog.proc_macro.iter())
        .map(String::as_str)
        .collect();
    let dev_allowed: BTreeSet<&str> = runtime_allowed
        .iter()
        .copied()
        .chain(config.catalog.dev.iter().map(String::as_str))
        .collect();
    let all_catalog: BTreeSet<&str> = dev_allowed.clone();

    let canonical_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let members = discover_workspace_members(root).unwrap_or_else(|_| vec![root.to_path_buf()]);

    // 1. Check root [workspace.dependencies] and every member Cargo.toml for SR-D-CATALOG & SR-D-GIT.
    let mut manifests = vec![root.join("Cargo.toml")];
    for member in &members {
        let m = member.join("Cargo.toml");
        if m != root.join("Cargo.toml") {
            manifests.push(m);
        }
    }

    let mut ctx = DepCheckCtx {
        canonical_root: &canonical_root,
        findings: &mut findings,
        outside_catalog: &mut outside_catalog,
    };

    for manifest in &manifests {
        let rel = normalize_rel_path(root, manifest).unwrap_or_else(|| String::from("Cargo.toml"));
        let Ok(content) = fs::read_to_string(manifest) else {
            continue;
        };
        let Ok(value) = toml::from_str::<toml::Value>(&content) else {
            continue;
        };
        let manifest_dir = manifest.parent().unwrap_or(root);

        if let Some(ws_deps) = value
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(toml::Value::as_table)
        {
            check_dep_table(
                manifest_dir,
                &rel,
                ws_deps,
                &all_catalog,
                "workspace.dependencies",
                &mut ctx,
            );
        }

        for (section, allowed) in [
            ("dependencies", &runtime_allowed),
            ("build-dependencies", &runtime_allowed),
            ("dev-dependencies", &dev_allowed),
        ] {
            if let Some(deps) = value.get(section).and_then(toml::Value::as_table) {
                check_dep_table(manifest_dir, &rel, deps, allowed, section, &mut ctx);
            }
        }

        if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
            for (triple, cfg) in targets {
                for (section, allowed) in [
                    ("dependencies", &runtime_allowed),
                    ("build-dependencies", &runtime_allowed),
                    ("dev-dependencies", &dev_allowed),
                ] {
                    if let Some(deps) = cfg.get(section).and_then(toml::Value::as_table) {
                        let label = format!("target.{triple}.{section}");
                        check_dep_table(manifest_dir, &rel, deps, allowed, &label, &mut ctx);
                    }
                }
            }
        }
    }

    // 2. Check Cargo.lock for git dependencies (SR-D-GIT) and publish age (SR-D-AGE).
    let mut has_external_deps = false;
    let lock_path = root.join("Cargo.lock");
    if let Ok(lock_content) = fs::read_to_string(&lock_path) {
        match toml::from_str::<CargoLock>(&lock_content) {
            Ok(cargo_lock) => {
                let min_age_secs = config.min_publish_age_days.saturating_mul(86_400);
                let cargo_home = resolve_cargo_home(env);
                for pkg in cargo_lock.package {
                    let Some(source) = pkg.source else {
                        continue;
                    };
                    has_external_deps = true;
                    if source.starts_with("git+") {
                        findings.push(Finding::error(
                            "SR-D-GIT",
                            Some(String::from("Cargo.lock")),
                            None,
                            None,
                            format!("git dependency `{} {}` is forbidden ({source})", pkg.name, pkg.version),
                            "replace git dependencies with vetted crates.io releases from [catalog]",
                        ));
                        continue;
                    }
                    if source == CRATES_IO_SOURCE && all_catalog.contains(pkg.name.as_str()) {
                        match lookup_pubtime_secs(&cargo_home, &pkg.name, &pkg.version) {
                            Some(pubtime_secs) => {
                                let age_secs = now_secs.saturating_sub(pubtime_secs);
                                if age_secs < min_age_secs {
                                    let age_days = age_secs / 86_400;
                                    too_new = too_new.saturating_add(1);
                                    findings.push(Finding::error(
                                        "SR-D-AGE",
                                        Some(String::from("Cargo.lock")),
                                        None,
                                        None,
                                        format!(
                                            "catalog crate `{} {}` is only {age_days} day(s) old (minimum is {} days)",
                                            pkg.name, pkg.version, config.min_publish_age_days
                                        ),
                                        "pin an older release published at least min_publish_age_days ago",
                                    ));
                                }
                            }
                            None => {
                                too_new = too_new.saturating_add(1);
                                findings.push(Finding::error(
                                    "SR-D-AGE",
                                    Some(String::from("Cargo.lock")),
                                    None,
                                    None,
                                    format!(
                                        "could not verify crates.io `pubtime` for catalog crate `{} {}`",
                                        pkg.name, pkg.version
                                    ),
                                    "ensure the crates.io sparse index cache contains `pubtime` metadata for this crate version",
                                ));
                            }
                        }
                    }
                }
            }
            Err(err) => {
                findings.push(Finding::error(
                    "SR-D-DENY",
                    Some(String::from("Cargo.lock")),
                    None,
                    None,
                    format!("failed to parse Cargo.lock: {err}"),
                    "regenerate Cargo.lock cleanly",
                ));
            }
        }
    }

    // 3. Run cargo-deny (SR-D-DENY).
    let deny_toml = root.join("deny.toml");
    if deny_toml.is_file() {
        run_cargo_deny(root, env, ci, &mut findings);
    } else if has_external_deps {
        findings.push(Finding::error(
            "SR-D-DENY",
            Some(String::from("deny.toml")),
            None,
            None,
            "deny.toml is missing for a workspace with external dependencies",
            "restore the template deny.toml at the workspace root",
        ));
    }

    DepsSummary {
        findings,
        outside_catalog,
        too_new,
    }
}

struct DepCheckCtx<'a> {
    canonical_root: &'a Path,
    findings: &'a mut Vec<Finding>,
    outside_catalog: &'a mut usize,
}

fn check_dep_table(
    manifest_dir: &Path,
    rel_manifest: &str,
    deps: &toml::map::Map<String, toml::Value>,
    allowed: &BTreeSet<&str>,
    section: &str,
    ctx: &mut DepCheckCtx<'_>,
) {
    for (dep_key, spec) in deps {
        let mut crate_name = dep_key.as_str();
        let mut is_workspace_inherit = false;

        if let Some(table) = spec.as_table() {
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                is_workspace_inherit = true;
            }
            if let Some(pkg_override) = table.get("package").and_then(toml::Value::as_str) {
                crate_name = pkg_override;
            }
            if table.contains_key("git") {
                ctx.findings.push(Finding::error(
                    "SR-D-GIT",
                    Some(rel_manifest.to_owned()),
                    None,
                    None,
                    format!("git dependency `{dep_key}` in [{section}] is forbidden"),
                    "replace git dependencies with vetted crates.io releases from [catalog]",
                ));
                continue;
            }
            if let Some(path_str) = table.get("path").and_then(toml::Value::as_str) {
                let candidate = manifest_dir.join(path_str);
                let canon_target = fs::canonicalize(&candidate).unwrap_or(candidate);
                if path_inside_root(ctx.canonical_root, &canon_target) {
                    continue;
                }
                ctx.findings.push(Finding::error(
                    "SR-D-GIT",
                    Some(rel_manifest.to_owned()),
                    None,
                    None,
                    format!(
                        "path dependency `{dep_key}` (`{path_str}`) in [{section}] escapes the workspace"
                    ),
                    "move the crate inside the workspace or use a vetted crates.io release",
                ));
                continue;
            }
        }

        if is_workspace_inherit {
            continue;
        }

        if !allowed.contains(crate_name) {
            *ctx.outside_catalog = ctx.outside_catalog.saturating_add(1);
            ctx.findings.push(Finding::error(
                "SR-D-CATALOG",
                Some(rel_manifest.to_owned()),
                None,
                None,
                format!("direct dependency `{crate_name}` in [{section}] is not in [catalog]"),
                "remove the dependency or ask the human to vet and add it to strict-rust.toml [catalog]",
            ));
        }
    }
}

fn path_inside_root(canonical_root: &Path, candidate: &Path) -> bool {
    let root_s = strip_verbatim(canonical_root).replace('\\', "/");
    let cand_s = strip_verbatim(candidate).replace('\\', "/");
    let root_cmp = if cfg!(windows) {
        root_s.to_ascii_lowercase()
    } else {
        root_s
    };
    let cand_cmp = if cfg!(windows) {
        cand_s.to_ascii_lowercase()
    } else {
        cand_s
    };
    let root_trim = root_cmp.trim_end_matches('/');
    cand_cmp == root_trim || cand_cmp.starts_with(&format!("{root_trim}/"))
}

fn strip_verbatim(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if cfg!(windows)
        && let Some(stripped) = raw.strip_prefix("\\\\?\\")
    {
        return stripped.to_owned();
    }
    raw.into_owned()
}

fn run_cargo_deny(root: &Path, env: &ScrubbedEnv, ci: bool, findings: &mut Vec<Finding>) {
    let cargo_home = resolve_cargo_home(env);
    let has_advisory_db = cargo_home
        .as_ref()
        .is_some_and(|ch| ch.join("advisory-dbs").is_dir());

    let mut cmd = Command::new("cargo");
    cmd.current_dir(root);
    if ci {
        cmd.args(["deny", "check", "--hide-inclusion-graph"]);
    } else if has_advisory_db {
        cmd.args(["deny", "--offline", "check", "--hide-inclusion-graph"]);
    } else {
        findings.push(Finding::warn(
            "SR-D-DENY",
            Some(String::from("deny.toml")),
            None,
            None,
            "local advisory database not cached in CARGO_HOME/advisory-dbs; checked bans, licenses, and sources offline",
            "run `cargo deny fetch advisories` or verify in CI (`--ci`) to include advisory checks",
        ));
        cmd.args([
            "deny",
            "--offline",
            "check",
            "--hide-inclusion-graph",
            "bans",
            "licenses",
            "sources",
        ]);
    }
    env.apply_to_command(&mut cmd);

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) => {
            findings.push(Finding::error(
                "SR-D-DENY",
                Some(String::from("deny.toml")),
                None,
                None,
                format!("failed to invoke cargo deny: {err}"),
                "install cargo-deny: cargo install --locked cargo-deny",
            ));
            return;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let combined = format!("{stderr}\n{stdout}");
        let snippet: String = combined.trim().chars().take(600).collect();
        findings.push(Finding::error(
            "SR-D-DENY",
            Some(String::from("deny.toml")),
            None,
            None,
            format!("cargo deny check failed: {snippet}"),
            "resolve the cargo-deny error(s) in Cargo.toml, Cargo.lock, or deny.toml",
        ));
    }
}

pub fn resolve_cargo_home(env: &ScrubbedEnv) -> Option<PathBuf> {
    if let Some(ch) = get_env_value(env.kept(), "CARGO_HOME")
        && !ch.is_empty()
    {
        return Some(PathBuf::from(ch));
    }
    let home = get_env_value(env.kept(), "HOME")
        .or_else(|| get_env_value(env.kept(), "USERPROFILE"))?;
    Some(PathBuf::from(home).join(".cargo"))
}

#[must_use]
pub fn load_index_entries(cargo_home: &Option<PathBuf>, name: &str) -> Vec<IndexEntry> {
    let Some(ch) = cargo_home.as_ref() else {
        return Vec::new();
    };
    let Some(rel) = sparse_index_rel_path(name) else {
        return Vec::new();
    };
    let index_root = ch.join("registry").join("index");
    let Ok(entries) = fs::read_dir(index_root) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !dir_name.starts_with("index.crates.io-") {
            continue;
        }
        for candidate in [dir.join(".cache").join(&rel), dir.join(&rel)] {
            if let Ok(bytes) = fs::read(&candidate) {
                let text = String::from_utf8_lossy(&bytes);
                for segment in text.split(['\0', '\n']) {
                    let trimmed = segment.trim();
                    if !trimmed.starts_with('{') {
                        continue;
                    }
                    if let Ok(parsed) = serde_json::from_str::<IndexEntry>(trimmed) {
                        out.push(parsed);
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    out
}

#[must_use]
pub fn sparse_index_rel_path(crate_name: &str) -> Option<String> {
    let lower = crate_name.to_ascii_lowercase();
    let len = lower.len();
    match len {
        0 => None,
        1 => Some(format!("1/{lower}")),
        2 => Some(format!("2/{lower}")),
        3 => {
            let first = lower.get(..1)?;
            Some(format!("3/{first}/{lower}"))
        }
        _ => {
            let p1 = lower.get(..2)?;
            let p2 = lower.get(2..4)?;
            Some(format!("{p1}/{p2}/{lower}"))
        }
    }
}

#[must_use]
pub fn lookup_pubtime_secs(cargo_home: &Option<PathBuf>, name: &str, version: &str) -> Option<u64> {
    let ch = cargo_home.as_ref()?;
    let rel = sparse_index_rel_path(name)?;
    let index_root = ch.join("registry").join("index");
    let entries = fs::read_dir(index_root).ok()?;

    for entry in entries.flatten() {
        let dir = entry.path();
        let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !dir_name.starts_with("index.crates.io-") {
            continue;
        }
        for candidate in [dir.join(".cache").join(&rel), dir.join(&rel)] {
            if let Ok(bytes) = fs::read(&candidate)
                && let Some(secs) = extract_pubtime_from_index_bytes(&bytes, version)
            {
                return Some(secs);
            }
        }
    }
    None
}

#[must_use]
pub fn extract_pubtime_from_index_bytes(bytes: &[u8], target_version: &str) -> Option<u64> {
    let text = String::from_utf8_lossy(bytes);
    for segment in text.split(['\0', '\n']) {
        let trimmed = segment.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<IndexEntry>(trimmed) else {
            continue;
        };
        if entry.vers == target_version {
            let pubtime = entry.pubtime?;
            return parse_iso8601_utc_secs(&pubtime);
        }
    }
    None
}

#[must_use]
pub fn parse_iso8601_utc_secs(s: &str) -> Option<u64> {
    let trimmed = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix("+00:00"))?;
    let (date_part, time_part) = trimmed.split_once('T')?;
    let time_no_frac = time_part.split('.').next()?;

    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: i64 = d_parts.next()?.parse().ok()?;
    let day: i64 = d_parts.next()?.parse().ok()?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let mut t_parts = time_no_frac.split(':');
    let hour: u64 = t_parts.next()?.parse().ok()?;
    let min: u64 = t_parts.next()?.parse().ok()?;
    let sec: u64 = t_parts.next()?.parse().ok()?;
    if t_parts.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }

    // Howard Hinnant's days_from_civil using checked/saturating arithmetic.
    let y = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = if y >= 0 { y } else { y.saturating_sub(399) } / 400;
    let yoe = y.saturating_sub(era.saturating_mul(400));
    let m_adj = if month > 2 {
        month.saturating_sub(3)
    } else {
        month.saturating_add(9)
    };
    let doy = (m_adj.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(day.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    let days = era
        .saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468);
    let days_u64 = u64::try_from(days).ok()?;
    Some(
        days_u64
            .saturating_mul(86_400)
            .saturating_add(hour.saturating_mul(3_600))
            .saturating_add(min.saturating_mul(60))
            .saturating_add(sec),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_index_paths_match_cargo_rules() {
        assert_eq!(sparse_index_rel_path("a").as_deref(), Some("1/a"));
        assert_eq!(sparse_index_rel_path("cc").as_deref(), Some("2/cc"));
        assert_eq!(sparse_index_rel_path("syn").as_deref(), Some("3/s/syn"));
        assert_eq!(sparse_index_rel_path("Serde").as_deref(), Some("se/rd/serde"));
    }

    #[test]
    fn iso8601_parsing_roundtrips_known_timestamps() {
        assert_eq!(parse_iso8601_utc_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc_secs("2025-12-25T00:00:00Z"),
            Some(1_766_620_800)
        );
        assert_eq!(
            parse_iso8601_utc_secs("2026-12-25T00:00:00Z"),
            Some(1_798_156_800)
        );
    }

    #[test]
    fn extracts_pubtime_from_nul_separated_cache() {
        let raw = b"header\x001.0.0\x00{\"name\":\"demo\",\"vers\":\"1.0.0\",\"pubtime\":\"2026-12-24T00:00:00Z\"}\x00";
        assert_eq!(
            extract_pubtime_from_index_bytes(raw, "1.0.0"),
            Some(1_798_070_400)
        );
    }
}
