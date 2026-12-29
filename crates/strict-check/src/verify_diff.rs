use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::config::StrictRustConfig;
use crate::env_scrub::ScrubbedEnv;
use crate::nextest;
use crate::output::{Finding, Severity};
use crate::verify_git::collect_touched_paths;
use crate::verify_mods::verify_test_modules;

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
    let Some(cfg) = req.config else {
        return 0;
    };
    let globset = match build_protected_globset(&cfg.paths.protected) {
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
    changed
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
    let listed = match nextest::list_tests(req.root, req.scrubbed) {
        Ok(names) => names,
        Err(err) => {
            findings.push(Finding::error(
                "SR-T-NAMES",
                err.to_string(),
                "ensure tests compile and cargo-nextest is installed",
            ));
            return (0, 0);
        }
    };

    findings.extend(check_scenario_coverage(req.spec_scenarios, &listed));
    let scenarios_covered = req
        .spec_scenarios
        .iter()
        .filter(|id| listed.iter().any(|test_name| scenario_matches_test(id, test_name)))
        .count();
    (listed.len(), scenarios_covered)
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
                    "add a test whose name includes the lowercased scenario ID",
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
                "include the matching lowercased scenario ID (for example `sr_001_...`) in the test name",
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
    let lower = test_name.to_ascii_lowercase();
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
    fn scenario_boundary_matching_avoids_prefix_collisions() {
        assert!(scenario_matches_test("SR-001", "behaviour::sr_001_add"));
        assert!(scenario_matches_test("SR-001", "app_core::tests::sr_001"));
        assert!(scenario_matches_test("SR-001", "sr_0010_and_sr_001_ok"));
        assert!(!scenario_matches_test("SR-001", "behaviour::sr_0010_add"));
        assert!(!scenario_matches_test("SR-001", "behaviour::mysr_001_add"));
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
