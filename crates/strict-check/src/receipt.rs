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
    pub protected_files_changed: usize,
    pub protected_changes_allowed: bool,
    pub tests_passed: usize,
    pub tests_total: usize,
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
    pub assurance: String,
    pub bolero_status: String,
    pub no_panic_status: String,
    pub proof_backend: String,
    pub proof_status: String,
    pub proofs_checked: usize,
    pub proof_cheats_found: usize,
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
        let score_display = match self.mutation_score_pct {
            Some(pct) => format!("{pct}%"),
            None => String::from("n/a"),
        };
        let override_label = if self.protected_changes_allowed {
            "yes"
        } else {
            "no"
        };
        let mut out = format!(
            "=== STRICT RUST RECEIPT  {}  ({}, strict-check {}, base {}) ===\n\
             {:<39}{}\n\
             {:<39}{}   (registered waivers: {})\n\
             {:<39}{}   (override: {})\n\
             {:<39}{}/{} passed, scenarios covered {}/{}\n\
             {:<39}{} found, {} killed, {} equivalent, {} unresolved\n\
             {:<39}{} (soft floor {}%)\n\
             {:<39}{} outside catalog, {} newer than {} days\n\
             {:<39}{}\n\
             {:<39}{}\n\
             {:<39}bolero={}, no-panic={}\n\
             {:<39}{} ({}, {} checked, {} cheats)\n\
             {:<39}{}\n",
            self.verdict, self.mode, self.strict_check_version, self.base_ref,
            "Unsafe in workspace source:", self.unsafe_count,
            "Suppression attributes:", self.suppression_count, self.registered_waivers,
            "Protected files changed vs base:", self.protected_files_changed, override_label,
            "Tests:", self.tests_passed, self.tests_total, self.scenarios_covered, self.scenarios_total,
            "Mutants in changed code:", self.mutants_found, self.mutants_killed, self.mutants_equivalent, self.mutants_unresolved,
            "Mutation score:", score_display, self.score_soft_floor_pct,
            "New dependencies:", self.new_deps_outside_catalog, self.new_deps_too_new, self.min_publish_age_days,
            "Declared capabilities:", self.declared_capabilities,
            "Assurance tier:", self.assurance,
            "Hardened gates:", self.bolero_status, self.no_panic_status,
            "Proof verification:", self.proof_backend, self.proof_status, self.proofs_checked, self.proof_cheats_found,
            "Not checked:", self.not_checked,
        );
        if !self.findings.is_empty() {
            out.push('\n');
            crate::output::append_findings_text(&mut out, &self.findings);
        }
        out
    }
}
