use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::config::{AssuranceTier, ProofBackend, discover_workspace_members};
use crate::output::Finding;

pub(super) fn check_assurance_config(root: &Path, findings: &mut Vec<Finding>) {
    let config_path = root.join("strict-rust.toml");
    if !config_path.is_file() {
        return;
    }
    let cfg = match crate::config::load_config(root) {
        Ok(loaded) => loaded,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-ASSURANCE",
                    format!("{err}"),
                    "fix strict-rust.toml syntax and set `assurance` to \"standard\", \"hardened\", or \"critical\"",
                )
                .with_file("strict-rust.toml"),
            );
            return;
        }
    };
    let tier = AssuranceTier::parse(&cfg.assurance);
    if tier.is_none() {
        findings.push(
            Finding::error(
                "SR-P-ASSURANCE",
                format!(
                    "invalid assurance tier `{}` in strict-rust.toml (expected \"standard\", \"hardened\", or \"critical\")",
                    cfg.assurance
                ),
                "set `assurance` in strict-rust.toml to \"standard\", \"hardened\", or \"critical\"",
            )
            .with_file("strict-rust.toml"),
        );
    }
    if ProofBackend::parse(&cfg.proof.backend).is_none() {
        findings.push(
            Finding::error(
                "SR-P-ASSURANCE",
                format!(
                    "invalid `[proof].backend` `{}` in strict-rust.toml (expected \"none\", \"kani\", or \"verus\")",
                    cfg.proof.backend
                ),
                "set `[proof].backend` in strict-rust.toml to \"none\", \"kani\", or \"verus\"",
            )
            .with_file("strict-rust.toml"),
        );
    }
    if tier == Some(AssuranceTier::Critical) {
        check_critical_core_crates(root, &cfg.proof.core_crates, findings);
    }
    check_spec_review_override(tier, cfg.spec.require_review, findings);
}

fn check_spec_review_override(
    tier: Option<AssuranceTier>,
    require_review: Option<bool>,
    findings: &mut Vec<Finding>,
) {
    if tier.is_some_and(|val| val >= AssuranceTier::Hardened) && require_review == Some(false) {
        findings.push(
            Finding::error(
                "SR-P-ASSURANCE",
                "`[spec].require_review = false` is forbidden on hardened and critical assurance tiers",
                "set `[spec].require_review = true` or remove the override in strict-rust.toml",
            )
            .with_file("strict-rust.toml"),
        );
    }
}

fn check_critical_core_crates(root: &Path, core_crates: &[String], findings: &mut Vec<Finding>) {
    if core_crates.is_empty() {
        findings.push(
            Finding::error(
                "SR-C-PURE-CORE",
                "critical assurance tier requires non-empty `[proof].core_crates` in strict-rust.toml",
                "list one or more pure-core workspace crate names under `[proof].core_crates`",
            )
            .with_file("strict-rust.toml"),
        );
        return;
    }

    let member_names = collect_workspace_package_names(root, findings);
    for crate_name in core_crates {
        if !member_names.contains(crate_name) {
            findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!(
                        "`[proof].core_crates` entry `{crate_name}` does not match any workspace member `[package].name`"
                    ),
                    "list only valid workspace member package names in `[proof].core_crates`",
                )
                .with_file("strict-rust.toml"),
            );
        }
    }
}

fn collect_workspace_package_names(root: &Path, findings: &mut Vec<Finding>) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let members = match discover_workspace_members(root) {
        Ok(list) => list,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-C-PURE-CORE",
                    format!("could not enumerate workspace members for `[proof].core_crates`: {err}"),
                    "fix root Cargo.toml workspace member configuration",
                )
                .with_file("Cargo.toml"),
            );
            return names;
        }
    };
    for member_dir in members {
        let Ok(content) = fs::read_to_string(member_dir.join("Cargo.toml")) else {
            continue;
        };
        let Ok(manifest) = toml::from_str::<toml::Value>(&content) else {
            continue;
        };
        if let Some(pkg_name) = manifest
            .get("package")
            .and_then(|pkg| pkg.get("name"))
            .and_then(toml::Value::as_str)
        {
            names.insert(pkg_name.to_owned());
        }
    }
    names
}
