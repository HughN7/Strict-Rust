use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::config::{
    StrictRustConfig, discover_workspace_members, load_config, load_toolchain_channel,
    normalize_rel_path,
};
use crate::deps;
use crate::env_scrub;
use crate::output::{Finding, Report};

#[must_use]
pub fn run_add(root: &Path, crate_name: &str, dev: bool) -> Report {
    let start = Instant::now();
    let expected_toolchain = load_toolchain_channel(root);
    let scrubbed = env_scrub::scrub_current_env(expected_toolchain.as_deref());
    let mut findings = scrubbed.findings.clone();

    let config = match load_config(root) {
        Ok(loaded) => loaded,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    format!("{err}"),
                    "ensure strict-rust.toml exists and is valid TOML",
                )
                .with_file("strict-rust.toml"),
            );
            return finish_add_report(findings, start);
        }
    };

    if !is_allowed_catalog_crate(&config, crate_name, dev) {
        findings.push(
            Finding::error(
                "SR-D-CATALOG",
                format!(
                    "crate `{crate_name}` is not in the approved [catalog] for this dependency kind"
                ),
                "choose a crate from [catalog] or ask the human to vet and add it to strict-rust.toml",
            )
            .with_file("strict-rust.toml"),
        );
        return finish_add_report(findings, start);
    }

    let Some(selected_version) =
        select_eligible_version(&scrubbed, crate_name, config.min_publish_age_days)
    else {
        findings.push(Finding::error(
            "SR-D-AGE",
            format!(
                "no non-yanked release of `{crate_name}` in the crates.io index cache is at least {} days old",
                config.min_publish_age_days
            ),
            "refresh the crates.io index cache or check min_publish_age_days in strict-rust.toml",
        ));
        return finish_add_report(findings, start);
    };

    let target_manifest = resolve_target_manifest(root);
    let rel_manifest =
        normalize_rel_path(root, &target_manifest).unwrap_or_else(|| String::from("Cargo.toml"));
    let write_spec = DepWriteSpec {
        target_manifest: &target_manifest,
        rel_manifest: &rel_manifest,
        dev,
        crate_name,
        selected_version: &selected_version,
    };
    write_added_dependency(&write_spec, &mut findings);

    finish_add_report(findings, start)
}

struct DepWriteSpec<'a> {
    target_manifest: &'a Path,
    rel_manifest: &'a str,
    dev: bool,
    crate_name: &'a str,
    selected_version: &'a str,
}

fn write_added_dependency(spec: &DepWriteSpec<'_>, findings: &mut Vec<Finding>) {
    let content = match fs::read_to_string(spec.target_manifest) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    format!("failed to read target manifest: {err}"),
                    "ensure Cargo.toml exists and is readable",
                )
                .with_file(spec.rel_manifest),
            );
            return;
        }
    };

    let section = if spec.dev {
        "[dev-dependencies]"
    } else {
        "[dependencies]"
    };
    let updated = match insert_dependency_line(&content, section, spec.crate_name, spec.selected_version) {
        Ok(text) => text,
        Err(msg) => {
            findings.push(
                Finding::error(
                    "SR-D-CATALOG",
                    msg,
                    "update the existing dependency entry instead of duplicating it",
                )
                .with_file(spec.rel_manifest),
            );
            return;
        }
    };
    if let Err(err) = fs::write(spec.target_manifest, updated) {
        findings.push(
            Finding::error(
                "SR-D-CATALOG",
                format!("failed to update target manifest: {err}"),
                "check write permissions on Cargo.toml",
            )
            .with_file(spec.rel_manifest),
        );
    }
}

fn finish_add_report(findings: Vec<Finding>, start: Instant) -> Report {
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("add", findings, duration_ms)
}

fn is_allowed_catalog_crate(config: &StrictRustConfig, crate_name: &str, dev: bool) -> bool {
    if config.catalog.runtime.iter().any(|entry| entry == crate_name)
        || config
            .catalog
            .proc_macro
            .iter()
            .any(|entry| entry == crate_name)
    {
        return true;
    }
    dev && config.catalog.dev.iter().any(|entry| entry == crate_name)
}

fn select_eligible_version(
    scrubbed: &env_scrub::ScrubbedEnv,
    crate_name: &str,
    min_publish_age_days: u64,
) -> Option<String> {
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let min_age_secs = min_publish_age_days.saturating_mul(86_400);
    let cargo_home = deps::resolve_cargo_home(scrubbed);
    let entries = deps::load_index_entries(&cargo_home, crate_name);

    let mut best: Option<((u64, u64, u64), String)> = None;
    for entry in entries {
        if entry.yanked {
            continue;
        }
        let Some(triple) = parse_stable_semver(&entry.vers) else {
            continue;
        };
        let Some(pubtime) = entry.pubtime.as_deref() else {
            continue;
        };
        let Some(pubtime_secs) = deps::parse_iso8601_utc_secs(pubtime) else {
            continue;
        };
        if now_secs.saturating_sub(pubtime_secs) < min_age_secs {
            continue;
        }
        let is_newer = match &best {
            None => true,
            Some((prev, _)) => triple > *prev,
        };
        if is_newer {
            best = Some((triple, entry.vers));
        }
    }

    best.map(|(_, version)| version)
}

fn resolve_target_manifest(root: &Path) -> PathBuf {
    let default_core = root.join("crates/app-core/Cargo.toml");
    if default_core.is_file() {
        return default_core;
    }
    if let Ok(members) = discover_workspace_members(root)
        && let Some(first) = members.first()
    {
        return first.join("Cargo.toml");
    }
    root.join("Cargo.toml")
}

fn parse_stable_semver(vers: &str) -> Option<(u64, u64, u64)> {
    if vers.contains('-') || vers.contains('+') {
        return None;
    }
    let mut parts = vers.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn insert_dependency_line(
    content: &str,
    section: &str,
    crate_name: &str,
    version: &str,
) -> Result<String, String> {
    let entry = format!("{crate_name} = \"={version}\"");
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    let Some(idx) = lines.iter().position(|line| {
        let bare = line.split('#').next().unwrap_or("").trim();
        bare == section
    }) else {
        let mut out = content.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(section);
        out.push('\n');
        out.push_str(&entry);
        out.push('\n');
        return Ok(out);
    };
    let end = lines
        .iter()
        .enumerate()
        .skip(idx.saturating_add(1))
        .find(|(_, line)| line.trim().starts_with('['))
        .map_or(lines.len(), |(pos, _)| pos);
    let already_present = lines
        .get(idx.saturating_add(1)..end)
        .unwrap_or(&[])
        .iter()
        .any(|line| {
            let bare = line.split('#').next().unwrap_or("").trim();
            bare.split_once('=')
                .is_some_and(|(key, _)| key.trim() == crate_name)
        });
    if already_present {
        return Err(format!("dependency `{crate_name}` already exists in {section}"));
    }
    lines.insert(idx.saturating_add(1), entry);
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_semver_skips_prereleases() {
        assert_eq!(parse_stable_semver("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_stable_semver("1.2.3-alpha.1"), None);
        assert_eq!(parse_stable_semver("1.2"), None);
    }

    #[test]
    fn inserts_into_existing_or_new_section() {
        let base = "[package]\nname = \"a\"\n\n[dependencies] # runtime\nthiserror = \"=2.0.21\"\n";
        let updated = insert_dependency_line(base, "[dependencies]", "serde", "1.0.228");
        assert!(updated.is_ok_and(|text| text.contains("[dependencies] # runtime\nserde = \"=1.0.228\"")));
        let dup = insert_dependency_line(base, "[dependencies]", "thiserror", "2.0.21");
        assert!(dup.is_err());

        let added_sec = insert_dependency_line(
            "[package]\nname = \"a\"\n",
            "[dev-dependencies]",
            "proptest",
            "1.12.0",
        );
        assert!(added_sec.is_ok_and(|text| text.contains("[dev-dependencies]\nproptest = \"=1.12.0\"")));
    }
}
