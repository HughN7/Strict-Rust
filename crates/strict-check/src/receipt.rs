use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::StrictCheckError;
use crate::output::Finding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub verdict: String,
    pub mode: String,
    pub strict_check_version: String,
    pub base_ref: String,
    pub unsafe_count: usize,
    pub suppression_count: usize,
    pub registered_waivers: usize,
    pub locked_files_changed: usize,
    pub test_review_status: String,
    pub locked_tests_passed: usize,
    pub locked_tests_total: usize,
    pub scenarios_covered: usize,
    pub scenarios_total: usize,
    pub mutants_found: usize,
    pub mutants_killed: usize,
    pub mutants_equivalent: usize,
    pub mutants_unresolved: usize,
    pub mutation_score_pct: Option<u32>,
    pub score_soft_floor_pct: u32,
    pub new_deps_outside_catalog: usize,
    pub new_deps_too_new: usize,
    pub min_publish_age_days: u64,
    pub declared_capabilities: String,
    pub not_checked: String,
    pub findings: Vec<Finding>,
}

impl Receipt {
    pub fn write_json(&self, root: &Path) -> Result<(), StrictCheckError> {
        let out_dir = root.join("target").join("strict-rust");
        fs::create_dir_all(&out_dir)?;
        let path = out_dir.join("receipt.json");
        let serialized = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{serialized}\n"))?;
        Ok(())
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "=== STRICT RUST RECEIPT  {}  ({}, strict-check {}, base {}) ===\n",
            self.verdict, self.mode, self.strict_check_version, self.base_ref
        ));
        out.push_str(&format!(
            "{:<39}{}\n",
            "Unsafe in workspace source:", self.unsafe_count
        ));
        out.push_str(&format!(
            "{:<39}{}   (registered waivers: {})\n",
            "Suppression attributes:", self.suppression_count, self.registered_waivers
        ));
        out.push_str(&format!(
            "{:<39}{}   (lock hash verified vs base)\n",
            "Locked files changed by Builder:", self.locked_files_changed
        ));
        out.push_str(&format!(
            "{:<39}{}\n",
            "Test review:", self.test_review_status
        ));
        out.push_str(&format!(
            "{:<39}{} passed, scenarios covered {}/{}\n",
            "Locked behaviour tests:",
            self.locked_tests_passed,
            self.scenarios_covered,
            self.scenarios_total
        ));
        out.push_str(&format!(
            "{:<39}{} found, {} killed, {} equivalent, {} unresolved\n",
            "Mutants in changed code:",
            self.mutants_found,
            self.mutants_killed,
            self.mutants_equivalent,
            self.mutants_unresolved
        ));
        let score_display = match self.mutation_score_pct {
            Some(pct) => format!("{pct}%"),
            None => String::from("n/a"),
        };
        out.push_str(&format!(
            "{:<39}{} (soft floor {}%)\n",
            "Mutation score:", score_display, self.score_soft_floor_pct
        ));
        out.push_str(&format!(
            "{:<39}{} outside catalog, {} newer than {} days\n",
            "New dependencies:",
            self.new_deps_outside_catalog,
            self.new_deps_too_new,
            self.min_publish_age_days
        ));
        out.push_str(&format!(
            "{:<39}{}\n",
            "Declared capabilities:", self.declared_capabilities
        ));
        out.push_str(&format!(
            "{:<39}{}\n",
            "Not checked:", self.not_checked
        ));

        if !self.findings.is_empty() {
            out.push('\n');
            for finding in &self.findings {
                let label = match finding.severity {
                    crate::output::Severity::Error => "VIOLATION ",
                    crate::output::Severity::Warn => "WARNING   ",
                };
                let loc = match (&finding.file, finding.line, finding.col) {
                    (Some(file), Some(line), Some(col)) => format!("{file}:{line}:{col}"),
                    (Some(file), Some(line), None) => format!("{file}:{line}"),
                    (Some(file), None, _) => file.clone(),
                    (None, _, _) => String::from("-"),
                };
                out.push_str(label);
                out.push_str(&finding.rule);
                out.push(' ');
                out.push_str(&loc);
                out.push(' ');
                out.push_str(&finding.message);
                out.push('\n');
                out.push_str("FIX HINT  ");
                out.push_str(&finding.fix_hint);
                out.push('\n');
            }
        }

        out
    }
}
