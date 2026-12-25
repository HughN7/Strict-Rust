use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::config::{discover_workspace_members, load_config, load_toolchain_channel, normalize_rel_path};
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
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-D-CATALOG",
                Some(String::from("strict-rust.toml")),
                None,
                None,
                format!("{err}"),
                "ensure strict-rust.toml exists and is valid TOML",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("add", findings, duration_ms);
        }
    };

    let allowed = if dev {
        config.catalog.runtime.iter().any(|c| c == crate_name)
            || config.catalog.proc_macro.iter().any(|c| c == crate_name)
            || config.catalog.dev.iter().any(|c| c == crate_name)
    } else {
        config.catalog.runtime.iter().any(|c| c == crate_name)
            || config.catalog.proc_macro.iter().any(|c| c == crate_name)
    };

    if !allowed {
        findings.push(Finding::error(
            "SR-D-CATALOG",
            Some(String::from("strict-rust.toml")),
            None,
            None,
            format!("crate `{crate_name}` is not in the approved [catalog] for this dependency kind"),
            "choose a crate from [catalog] or ask the human to vet and add it to strict-rust.toml",
        ));
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Report::from_findings("add", findings, duration_ms);
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let min_age_secs = config.min_publish_age_days.saturating_mul(86_400);
    let cargo_home = deps::resolve_cargo_home(&scrubbed);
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

    let Some((_, selected_version)) = best else {
        findings.push(Finding::error(
            "SR-D-AGE",
            None,
            None,
            None,
            format!(
                "no non-yanked release of `{crate_name}` in the crates.io index cache is at least {} days old",
                config.min_publish_age_days
            ),
            "refresh the crates.io index cache or check min_publish_age_days in strict-rust.toml",
        ));
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Report::from_findings("add", findings, duration_ms);
    };

    let target_manifest = if root.join("crates/app-core/Cargo.toml").is_file() {
        root.join("crates/app-core/Cargo.toml")
    } else if let Ok(members) = discover_workspace_members(root)
        && let Some(first) = members.first()
    {
        first.join("Cargo.toml")
    } else {
        root.join("Cargo.toml")
    };
    let rel_manifest =
        normalize_rel_path(root, &target_manifest).unwrap_or_else(|| String::from("Cargo.toml"));

    let content = match fs::read_to_string(&target_manifest) {
        Ok(c) => c,
        Err(err) => {
            findings.push(Finding::error(
                "SR-D-CATALOG",
                Some(rel_manifest),
                None,
                None,
                format!("failed to read target manifest: {err}"),
                "ensure Cargo.toml exists and is readable",
            ));
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Report::from_findings("add", findings, duration_ms);
        }
    };

    let section = if dev {
        "[dev-dependencies]"
    } else {
        "[dependencies]"
    };
    let updated = insert_dependency_line(&content, section, crate_name, &selected_version);
    if let Err(err) = fs::write(&target_manifest, updated) {
        findings.push(Finding::error(
            "SR-D-CATALOG",
            Some(rel_manifest),
            None,
            None,
            format!("failed to update target manifest: {err}"),
            "check write permissions on Cargo.toml",
        ));
    }

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Report::from_findings("add", findings, duration_ms)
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

fn insert_dependency_line(content: &str, section: &str, crate_name: &str, version: &str) -> String {
    let entry = format!("{crate_name} = \"={version}\"");
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    if let Some(idx) = lines.iter().position(|l| l.trim() == section) {
        lines.insert(idx.saturating_add(1), entry);
        let mut out = lines.join("\n");
        out.push('\n');
        out
    } else {
        let mut out = content.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
        out.push_str(section);
        out.push('\n');
        out.push_str(&entry);
        out.push('\n');
        out
    }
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
        let base = "[package]\nname = \"a\"\n\n[dependencies]\nthiserror = \"=2.0.21\"\n";
        let updated = insert_dependency_line(base, "[dependencies]", "serde", "1.0.228");
        assert!(updated.contains("serde = \"=1.0.228\""));

        let added_sec = insert_dependency_line("[package]\nname = \"a\"\n", "[dev-dependencies]", "proptest", "1.12.0");
        assert!(added_sec.contains("[dev-dependencies]\nproptest = \"=1.12.0\""));
    }
}
