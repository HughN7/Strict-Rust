use std::fs;
use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::config::{StrictRustConfig, discover_workspace_members, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::nextest;
use crate::output::{Finding, Severity};
use crate::verify_git::{collect_touched_paths, list_files_at_base, read_file_at_base};
use crate::verify_mods::verify_test_modules;

const HARDCODED_PROTECTED_FLOOR: &[&str] = &[
    "strict-rust.*",
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    ".clippy.toml",
    "**/clippy.toml",
    "**/.clippy.toml",
    "deny.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "**/rust-toolchain",
    "**/rust-toolchain.toml",
    "proptest-regressions/**",
    "**/proptest-regressions/**",
    ".cargo/**",
    "**/.cargo/**",
    ".config/**",
    ".github/**",
    "spec/**",
];

const MEMBER_PROTECTED_SUFFIXES: &[&str] = &[
    "Cargo.toml",
    "build.rs",
    "tests.rs",
    "tests/**",
    "src/**/tests.rs",
    "src/**/tests/**",
    "benches/**",
    "examples/**",
    "proptest-regressions/**",
];

pub(crate) struct DiffVerifyState {
    pub protected_files_changed: usize,
    pub tests_total: usize,
    pub scenarios_covered: usize,
}

pub(crate) struct DiffCheckRequest<'a> {
    pub root: &'a Path,
    pub base: &'a str,
    pub scrubbed: &'a ScrubbedEnv,
    pub config: Option<&'a StrictRustConfig>,
    pub spec_scenarios: &'a [String],
    pub compiled_ok: bool,
    pub allow_protected_changes: bool,
}

pub(crate) fn verify_diff_and_tests(
    req: &DiffCheckRequest<'_>,
    findings: &mut Vec<Finding>,
) -> DiffVerifyState {
    let protected_files_changed = check_protected_diff(req, findings);
    verify_test_modules(req.root, findings);

    let (tests_total, scenarios_covered) = if req.compiled_ok {
        check_listed_tests_and_scenarios(req, findings)
    } else {
        (0, 0)
    };

    DiffVerifyState {
        protected_files_changed,
        tests_total,
        scenarios_covered,
    }
}

fn check_protected_diff(req: &DiffCheckRequest<'_>, findings: &mut Vec<Finding>) -> usize {
    let mut patterns = collect_protected_patterns(req, findings);
    patterns.extend(collect_dynamic_member_protected_globs(req.root));
    patterns.extend(collect_base_member_protected_globs(req));
    patterns.sort();
    patterns.dedup();

    let globset = match build_protected_globset(&patterns) {
        Ok(set) => set,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-PROTECTED",
                    format!("failed to compile `[paths].protected` globs: {err}"),
                    "fix glob syntax in strict-rust.toml",
                )
                .with_file("strict-rust.toml"),
            );
            return 1;
        }
    };

    let touched_paths = match collect_touched_paths(req.root, req.base, req.scrubbed) {
        Ok(paths) => paths,
        Err(err) => {
            findings.push(
                Finding::error(
                    "SR-T-PROTECTED",
                    format!("failed to inspect git diff against `{}`: {err}", req.base),
                    "ensure git is available and --base points to a valid git revision",
                )
                .with_file("strict-rust.toml"),
            );
            return 1;
        }
    };

    let mut changed: usize = 0;
    for path in touched_paths {
        let normalized = path.replace('\\', "/");
        if !globset.is_match(&normalized) {
            continue;
        }
        changed = changed.saturating_add(1);
        findings.push(protected_change_finding(
            &normalized,
            req.base,
            req.allow_protected_changes,
        ));
    }
    if req.config.is_none() && changed == 0 {
        return 1;
    }
    changed
}

fn collect_protected_patterns(req: &DiffCheckRequest<'_>, findings: &mut Vec<Finding>) -> Vec<String> {
    let mut patterns: Vec<String> = HARDCODED_PROTECTED_FLOOR
        .iter()
        .map(|pat| String::from(*pat))
        .collect();
    if let Some(cfg) = req.config {
        patterns.extend(cfg.paths.protected.iter().cloned());
    }
    match read_file_at_base(req.root, req.base, "strict-rust.toml", req.scrubbed) {
        Ok(Some(base_src)) => match toml::from_str::<StrictRustConfig>(&base_src) {
            Ok(base_cfg) => patterns.extend(base_cfg.paths.protected),
            Err(err) => findings.push(
                Finding::error(
                    "SR-T-PROTECTED",
                    format!("failed to parse base `strict-rust.toml` at `{}`: {err}", req.base),
                    "restore valid `strict-rust.toml` on the base branch",
                )
                .with_file("strict-rust.toml"),
            ),
        },
        Ok(None) => {}
        Err(err) => findings.push(
            Finding::error(
                "SR-T-PROTECTED",
                format!("failed to read base `strict-rust.toml` at `{}`: {err}", req.base),
                "ensure git is available and --base points to a valid git revision",
            )
            .with_file("strict-rust.toml"),
        ),
    }
    patterns
}

fn collect_dynamic_member_protected_globs(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(members) = discover_workspace_members(root) else {
        return out;
    };
    for member in members {
        let prefix = if member == root {
            String::new()
        } else if let Some(rel) = normalize_rel_path(root, &member) {
            format!("{rel}/")
        } else {
            continue;
        };
        for suffix in MEMBER_PROTECTED_SUFFIXES {
            out.push(format!("{prefix}{suffix}"));
        }
        if let Ok(content) = fs::read_to_string(member.join("Cargo.toml")) {
            collect_custom_manifest_protected_paths(&content, &prefix, &mut out);
        }
    }
    out
}

fn collect_base_member_protected_globs(req: &DiffCheckRequest<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(base_files) = list_files_at_base(req.root, req.base, req.scrubbed) else {
        return out;
    };
    for rel in base_files {
        let Some(member_dir) = rel.strip_suffix("/Cargo.toml") else {
            continue;
        };
        if member_dir.is_empty() || member_dir == "target" || member_dir.starts_with("target/") {
            continue;
        }
        let prefix = format!("{member_dir}/");
        for suffix in MEMBER_PROTECTED_SUFFIXES {
            out.push(format!("{prefix}{suffix}"));
        }
        if let Ok(Some(content)) = read_file_at_base(req.root, req.base, &rel, req.scrubbed) {
            collect_custom_manifest_protected_paths(&content, &prefix, &mut out);
        }
    }
    out
}

fn collect_custom_manifest_protected_paths(content: &str, prefix: &str, out: &mut Vec<String>) {
    let Ok(value) = toml::from_str::<toml::Value>(content) else {
        return;
    };
    if let Some(build_path) = value
        .get("package")
        .and_then(|pkg| pkg.get("build"))
        .and_then(toml::Value::as_str)
    {
        let clean = build_path.replace('\\', "/");
        out.push(format!("{prefix}{}", clean.trim_start_matches("./")));
    }
    for section in ["test", "bench", "example"] {
        collect_section_entry_paths(&value, section, prefix, out);
    }
}

fn collect_section_entry_paths(
    value: &toml::Value,
    section: &str,
    prefix: &str,
    out: &mut Vec<String>,
) {
    let Some(entries) = value.get(section).and_then(toml::Value::as_array) else {
        return;
    };
    for entry in entries {
        if let Some(path) = entry.get("path").and_then(toml::Value::as_str) {
            let clean = path.replace('\\', "/");
            out.push(format!("{prefix}{}", clean.trim_start_matches("./")));
        }
    }
}

fn protected_change_finding(path: &str, base: &str, allow_protected_changes: bool) -> Finding {
    if allow_protected_changes {
        Finding {
            rule: String::from("SR-T-PROTECTED"),
            severity: Severity::Warn,
            file: Some(path.to_owned()),
            line: None,
            col: None,
            message: format!(
                "protected path `{path}` was modified relative to `{base}` (allowed via --allow-protected-changes)"
            ),
            fix_hint: String::from("ensure protected path changes are reviewed via CODEOWNERS / PR review"),
        }
    } else {
        Finding::error(
            "SR-T-PROTECTED",
            format!("protected path `{path}` was modified relative to `{base}`"),
            "revert changes to protected paths, or pass `--allow-protected-changes` in a reviewed spec/test/policy PR",
        )
        .with_file(path)
    }
}

pub(crate) fn build_protected_globset(patterns: &[String]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = GlobBuilder::new(pattern)
            .case_insensitive(cfg!(any(windows, target_os = "macos")))
            .literal_separator(true)
            .build()
            .map_err(|err| format!("invalid glob `{pattern}`: {err}"))?;
        let _ = builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| format!("invalid protected globset: {err}"))
}

fn check_listed_tests_and_scenarios(
    req: &DiffCheckRequest<'_>,
    findings: &mut Vec<Finding>,
) -> (usize, usize) {
    let list_res = match nextest::list_tests(req.root, req.scrubbed) {
        Ok(res) => res,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-NAMES",
                err.to_string(),
                "ensure tests compile and cargo-nextest is installed",
            ));
            return (0, 0);
        }
    };

    for ignored_name in &list_res.ignored {
        findings.push(Finding::error(
            "SR-T-NAMES",
            format!("test `{ignored_name}` is marked `#[ignore]` and would be skipped"),
            "remove `#[ignore]` so all tests execute on every run",
        ));
    }
    for filtered_name in &list_res.filtered_out {
        findings.push(Finding::error(
            "SR-T-NAMES",
            format!("test `{filtered_name}` was filtered out by nextest configuration"),
            "remove default-filter exclusions from `.config/nextest.toml`",
        ));
    }

    findings.extend(check_scenario_coverage(req.spec_scenarios, &list_res.active));
    let scenarios_covered = req
        .spec_scenarios
        .iter()
        .filter(|id| {
            list_res
                .active
                .iter()
                .any(|test_name| scenario_matches_test(id, test_name))
        })
        .count();
    (list_res.active.len(), scenarios_covered)
}

#[must_use]
pub fn check_scenario_coverage(scenario_ids: &[String], test_names: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if scenario_ids.is_empty() {
        findings.push(
            Finding::error(
                "SR-T-SCENARIOS",
                "no scenario headings (`## SR-NNN: ...`) found in spec/behaviour.md",
                "add at least one Given/When/Then scenario heading starting with `## SR-001:`",
            )
            .with_file("spec/behaviour.md"),
        );
        return findings;
    }

    for id in scenario_ids {
        let covered = test_names
            .iter()
            .any(|name| scenario_matches_test(id, name));
        if !covered {
            let needle = scenario_needle(id);
            findings.push(
                Finding::error(
                    "SR-T-SCENARIOS",
                    format!("scenario `{id}` is not covered by any test containing `{needle}`"),
                    "add a test whose function name includes the lowercased scenario ID",
                )
                .with_file("spec/behaviour.md"),
            );
        }
    }

    for test_name in test_names {
        let names_scenario = scenario_ids
            .iter()
            .any(|id| scenario_matches_test(id, test_name));
        if !names_scenario {
            findings.push(Finding::error(
                "SR-T-SCENARIOS",
                format!("test `{test_name}` does not reference any scenario ID from spec/behaviour.md"),
                "include the matching lowercased scenario ID (for example `sr_001_...`) in the test function name",
            ));
        }
    }
    findings
}

#[must_use]
pub fn scenario_matches_test(scenario_id: &str, test_name: &str) -> bool {
    let needle = scenario_needle(scenario_id);
    if needle.is_empty() {
        return false;
    }
    // Match only the final `::` segment (the test function name) so module names cannot spoof coverage.
    let fn_name = test_name.rsplit("::").next().unwrap_or(test_name);
    let lower = fn_name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle_len = needle.len();
    lower.match_indices(&needle).any(|(idx, _)| {
        let prefix_ok = match idx.checked_sub(1).and_then(|prev| bytes.get(prev)) {
            None => true,
            Some(byte) => !byte.is_ascii_alphanumeric(),
        };
        let suffix_ok = match idx.checked_add(needle_len).and_then(|next| bytes.get(next)) {
            None => true,
            Some(byte) => !byte.is_ascii_digit(),
        };
        prefix_ok && suffix_ok
    })
}

#[must_use]
pub fn scenario_needle(scenario_id: &str) -> String {
    scenario_id.to_ascii_lowercase().replace('-', "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_boundary_matching_avoids_prefix_and_module_collisions() {
        assert!(scenario_matches_test("SR-001", "behaviour::sr_001_add"));
        assert!(scenario_matches_test("SR-001", "app_core::tests::sr_001"));
        assert!(scenario_matches_test("SR-001", "sr_0010_and_sr_001_ok"));
        assert!(!scenario_matches_test("SR-001", "behaviour::sr_0010_add"));
        assert!(!scenario_matches_test("SR-001", "behaviour::mysr_001_add"));
        assert!(!scenario_matches_test("SR-001", "app_core::sr_001_suite::untagged"));
    }

    #[test]
    fn scenario_coverage_is_bidirectional() {
        let scenarios = vec![String::from("SR-001"), String::from("SR-002")];
        let tests = vec![
            String::from("behaviour::sr_001_adds"),
            String::from("behaviour::untagged_helper_test"),
        ];
        let findings = check_scenario_coverage(&scenarios, &tests);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|finding| finding.rule == "SR-T-SCENARIOS"));
    }

    #[test]
    fn protected_globset_matches_nested_tests_and_configs() {
        let patterns = vec![
            String::from("crates/*/tests/**"),
            String::from("crates/*/src/**/tests.rs"),
            String::from("clippy.toml"),
        ];
        let set = build_protected_globset(&patterns).expect("globset");
        assert!(set.is_match("crates/app-core/tests/behaviour.rs"));
        assert!(set.is_match("crates/app-core/src/tests.rs"));
        assert!(set.is_match("crates/app-core/src/nested/tests.rs"));
        assert!(set.is_match("clippy.toml"));
        assert!(!set.is_match("crates/app-core/src/lib.rs"));
    }
}
