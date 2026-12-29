use std::fs;
use std::path::Path;

use crate::config::{discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

const REQUIRED_RUST_FORBID_LINTS: &[&str] = &[
    "unsafe_code",
    "unsafe_op_in_unsafe_fn",
    "static_mut_refs",
];

const REQUIRED_RUST_DENY_LINTS: &[&str] = &["unused_must_use"];

const REQUIRED_CLIPPY_DENY_LINTS: &[&str] = &[
    "unwrap_used",
    "expect_used",
    "panic",
    "indexing_slicing",
    "arithmetic_side_effects",
    "as_conversions",
    "cast_possible_truncation",
    "cast_sign_loss",
    "cast_possible_wrap",
    "allow_attributes",
    "allow_attributes_without_reason",
    "unreachable",
    "todo",
    "unimplemented",
    "exit",
    "mem_forget",
    "dbg_macro",
    "string_slice",
    "get_unwrap",
    "unwrap_in_result",
    "panic_in_result_fn",
    "wildcard_enum_match_arm",
    "let_underscore_must_use",
    "let_underscore_future",
    "unused_result_ok",
    "map_err_ignore",
    "large_futures",
    "disallowed_methods",
    "disallowed_types",
];

const REQUIRED_CLIPPY_WARN_LINTS: &[&str] = &["redundant_clone"];

struct LintRuleSpec<'a> {
    section: &'a str,
    required: &'a [&'a str],
    accepted_levels: &'a [&'a str],
    expected_label: &'a str,
}

pub(super) fn check_workspace_lints(root: &Path, findings: &mut Vec<Finding>) {
    let manifest_path = root.join("Cargo.toml");
    let content = match fs::read_to_string(&manifest_path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-INHERIT",
                    format!("could not read root Cargo.toml: {err}"),
                    "ensure root Cargo.toml exists and defines SPEC section 5.1 [workspace.lints]",
                )
                .with_file("Cargo.toml"),
            );
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-INHERIT",
                    format!("could not parse root Cargo.toml: {err}"),
                    "fix TOML syntax in root Cargo.toml",
                )
                .with_file("Cargo.toml"),
            );
            return;
        }
    };
    check_workspace_member_rules(&value, findings);
    let Some(ws_lints) = value
        .get("workspace")
        .and_then(|workspace| workspace.get("lints"))
        .and_then(toml::Value::as_table)
    else {
        findings.push(
            Finding::error(
                "SR-P-LINTS-INHERIT",
                "root Cargo.toml is missing `[workspace.lints]`",
                "restore SPEC section 5.1 `[workspace.lints.rust]` and `[workspace.lints.clippy]` in root Cargo.toml",
            )
            .with_file("Cargo.toml"),
        );
        return;
    };

    check_workspace_rust_lints(ws_lints, findings);
    check_workspace_clippy_lints(ws_lints, findings);
}

fn check_workspace_member_rules(value: &toml::Value, findings: &mut Vec<Finding>) {
    let Some(ws) = value.get("workspace").and_then(toml::Value::as_table) else {
        return;
    };
    if ws.contains_key("default-members") {
        findings.push(
            Finding::error(
                "SR-P-LINTS-INHERIT",
                "root Cargo.toml sets `[workspace].default-members`, which can hide crates from checks",
                "remove `default-members` from `[workspace]` so all workspace members are checked",
            )
            .with_file("Cargo.toml"),
        );
    }
    let Some(members) = ws.get("members").and_then(toml::Value::as_array) else {
        return;
    };
    for pattern in members.iter().filter_map(toml::Value::as_str) {
        let is_windows_drive = pattern.len() >= 2
            && pattern.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && pattern.as_bytes().get(1) == Some(&b':');
        let is_abs = Path::new(pattern).is_absolute()
            || pattern.starts_with(['/', '\\'])
            || is_windows_drive;
        if is_abs || pattern.split(['/', '\\']).any(|seg| seg == "..") {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-INHERIT",
                    format!("workspace member pattern `{pattern}` escapes the repository root"),
                    "keep all workspace members as relative paths inside the repository root",
                )
                .with_file("Cargo.toml"),
            );
        }
    }
}

pub(super) fn check_member_lints(root: &Path, findings: &mut Vec<Finding>) {
    let members = match discover_workspace_members(root) {
        Ok(list) => list,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-INHERIT",
                    format!("could not enumerate workspace members: {err}"),
                    "ensure root Cargo.toml is valid TOML with valid [workspace].members globs",
                )
                .with_file("Cargo.toml"),
            );
            return;
        }
    };

    for member in members {
        check_single_member_manifest(root, &member, findings);
    }
}

fn check_workspace_rust_lints(
    ws_lints: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    let Some(rust_table) = ws_lints.get("rust").and_then(toml::Value::as_table) else {
        findings.push(
            Finding::error(
                "SR-P-LINTS-INHERIT",
                "root Cargo.toml is missing `[workspace.lints.rust]`",
                "restore SPEC section 5.1 `[workspace.lints.rust]` in root Cargo.toml",
            )
            .with_file("Cargo.toml"),
        );
        return;
    };
    check_lint_levels(
        rust_table,
        &LintRuleSpec {
            section: "workspace.lints.rust",
            required: REQUIRED_RUST_FORBID_LINTS,
            accepted_levels: &["forbid"],
            expected_label: "forbid",
        },
        findings,
    );
    check_lint_levels(
        rust_table,
        &LintRuleSpec {
            section: "workspace.lints.rust",
            required: REQUIRED_RUST_DENY_LINTS,
            accepted_levels: &["deny", "forbid"],
            expected_label: "deny",
        },
        findings,
    );
    check_disallowed_extra_lints(rust_table, "workspace.lints.rust", &[], findings);
}

fn check_workspace_clippy_lints(
    ws_lints: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    let Some(clippy_table) = ws_lints.get("clippy").and_then(toml::Value::as_table) else {
        findings.push(
            Finding::error(
                "SR-P-LINTS-INHERIT",
                "root Cargo.toml is missing `[workspace.lints.clippy]`",
                "restore SPEC section 5.1 `[workspace.lints.clippy]` in root Cargo.toml",
            )
            .with_file("Cargo.toml"),
        );
        return;
    };
    check_lint_levels(
        clippy_table,
        &LintRuleSpec {
            section: "workspace.lints.clippy",
            required: REQUIRED_CLIPPY_DENY_LINTS,
            accepted_levels: &["deny", "forbid"],
            expected_label: "deny",
        },
        findings,
    );
    check_lint_levels(
        clippy_table,
        &LintRuleSpec {
            section: "workspace.lints.clippy",
            required: REQUIRED_CLIPPY_WARN_LINTS,
            accepted_levels: &["warn", "deny", "forbid"],
            expected_label: "warn",
        },
        findings,
    );
    check_disallowed_extra_lints(
        clippy_table,
        "workspace.lints.clippy",
        REQUIRED_CLIPPY_WARN_LINTS,
        findings,
    );
}

fn check_disallowed_extra_lints(
    table: &toml::map::Map<String, toml::Value>,
    section: &str,
    allowed_warn_lints: &[&str],
    findings: &mut Vec<Finding>,
) {
    for (lint, raw_val) in table {
        let level = extract_lint_level(raw_val);
        let priority = raw_val
            .as_table()
            .and_then(|sub| sub.get("priority"))
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        if priority > 0 {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!("[{section}] sets positive priority ({priority}) on `{lint}`, which can override required lints"),
                    "remove `priority` overrides from `[workspace.lints]`",
                )
                .with_file("Cargo.toml"),
            );
        }
        if level == Some("allow") {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!("[{section}] sets `{lint}` to `allow`, which is forbidden"),
                    "remove `allow` entries from `[workspace.lints]`",
                )
                .with_file("Cargo.toml"),
            );
        } else if level == Some("warn") && !allowed_warn_lints.contains(&lint.as_str()) {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!("[{section}] downgrades `{lint}` to `warn`"),
                    "remove extra `warn` entries from `[workspace.lints]`",
                )
                .with_file("Cargo.toml"),
            );
        }
    }
}

fn check_lint_levels(
    table: &toml::map::Map<String, toml::Value>,
    spec: &LintRuleSpec<'_>,
    findings: &mut Vec<Finding>,
) {
    for lint in spec.required {
        let Some(raw_val) = table.get(*lint) else {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!(
                        "[{}] is missing required lint `{lint} = \"{}\"`",
                        spec.section, spec.expected_label
                    ),
                    format!("set `{lint} = \"{}\"` in [{}]", spec.expected_label, spec.section),
                )
                .with_file("Cargo.toml"),
            );
            continue;
        };
        let level = extract_lint_level(raw_val);
        let priority = raw_val
            .as_table()
            .and_then(|sub| sub.get("priority"))
            .and_then(toml::Value::as_integer)
            .unwrap_or(0);
        if priority != 0 {
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!("[{}] sets non-zero priority ({priority}) on required lint `{lint}`", spec.section),
                    format!("restore plain `{lint} = \"{}\"` without priority", spec.expected_label),
                )
                .with_file("Cargo.toml"),
            );
        }
        if !level.is_some_and(|val| spec.accepted_levels.contains(&val)) {
            let found_label = level.unwrap_or("<non-string>");
            findings.push(
                Finding::error(
                    "SR-P-LINTS-LOCAL",
                    format!(
                        "[{}] weakens required lint `{lint}` to `{found_label}` (expected `{}`)",
                        spec.section, spec.expected_label
                    ),
                    format!("restore `{lint} = \"{}\"` in [{}]", spec.expected_label, spec.section),
                )
                .with_file("Cargo.toml"),
            );
        }
    }
}

fn extract_lint_level(value: &toml::Value) -> Option<&str> {
    if let Some(level) = value.as_str() {
        return Some(level);
    }
    value.as_table()?.get("level")?.as_str()
}

fn check_single_member_manifest(root: &Path, member: &Path, findings: &mut Vec<Finding>) {
    let manifest_path = member.join("Cargo.toml");
    let rel =
        normalize_rel_path(root, &manifest_path).unwrap_or_else(|| String::from("Cargo.toml"));
    let content = match fs::read_to_string(&manifest_path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(Finding::error("SR-P-LINTS-INHERIT", format!("could not read member manifest: {err}"), "ensure the member Cargo.toml is readable").with_file(rel));
            return;
        }
    };
    let value: toml::Value = match toml::from_str(&content) {
        Ok(parsed) => parsed,
        Err(err) => {
            findings.push(Finding::error("SR-P-LINTS-INHERIT", format!("could not parse member Cargo.toml: {err}"), "fix TOML syntax in the member manifest").with_file(rel));
            return;
        }
    };
    let Some(lints_table) = value.get("lints").and_then(toml::Value::as_table) else {
        findings.push(Finding::error("SR-P-LINTS-INHERIT", "workspace member is missing `[lints] workspace = true`", "add `[lints]\\nworkspace = true` to the member Cargo.toml").with_file(rel));
        return;
    };
    if lints_table.get("workspace").and_then(toml::Value::as_bool) != Some(true) {
        findings.push(Finding::error("SR-P-LINTS-INHERIT", "workspace member does not set `[lints] workspace = true`", "set `[lints]\\nworkspace = true` in the member Cargo.toml").with_file(rel.clone()));
    }
    for key in lints_table.keys().filter(|key| key.as_str() != "workspace") {
        findings.push(Finding::error("SR-P-LINTS-LOCAL", format!("workspace member defines local lint table key `[lints.{key}]`"), "remove local lint overrides and inherit only `[lints] workspace = true`").with_file(rel.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_lints_tampering_is_detected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n\n[workspace.lints.rust]\nunsafe_code = \"deny\"\n\n[workspace.lints.clippy]\nunwrap_used = \"warn\"\n",
        )
        .expect("write manifest");
        let mut findings = Vec::new();
        check_workspace_lints(tmp.path(), &mut findings);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "SR-P-LINTS-LOCAL"
                    && finding.message.contains("unsafe_code"))
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "SR-P-LINTS-LOCAL"
                    && finding.message.contains("unwrap_used"))
        );
    }
}
