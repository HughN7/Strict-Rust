use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<u32>,
    pub message: String,
    pub fix_hint: String,
}

impl Finding {
    #[must_use]
    pub fn error(
        rule: impl Into<String>,
        file: Option<String>,
        line: Option<u32>,
        col: Option<u32>,
        message: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            severity: Severity::Error,
            file,
            line,
            col,
            message: message.into(),
            fix_hint: fix_hint.into(),
        }
    }

    #[must_use]
    pub fn warn(
        rule: impl Into<String>,
        file: Option<String>,
        line: Option<u32>,
        col: Option<u32>,
        message: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            severity: Severity::Warn,
            file,
            line,
            col,
            message: message.into(),
            fix_hint: fix_hint.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub errors: usize,
    pub warnings: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: u32,
    pub command: String,
    pub status: Status,
    pub findings: Vec<Finding>,
    pub summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<crate::receipt::Receipt>,
}

impl Report {
    #[must_use]
    pub fn not_implemented(command: &str, duration_ms: u64) -> Self {
        let finding = Finding::error(
            "SR-NOT-IMPLEMENTED",
            None,
            None,
            None,
            format!("command `{command}` is not implemented yet"),
            "this subcommand will be implemented in a later milestone",
        );
        Self::from_findings(command, vec![finding], duration_ms)
    }

    #[must_use]
    pub fn from_findings(command: &str, mut findings: Vec<Finding>, duration_ms: u64) -> Self {
        findings.sort_by(|a, b| {
            (&a.file, a.line, a.col, &a.rule, &a.message).cmp(&(
                &b.file, b.line, b.col, &b.rule, &b.message,
            ))
        });

        let mut errors: usize = 0;
        let mut warnings: usize = 0;
        for finding in &findings {
            match finding.severity {
                Severity::Error => errors = errors.saturating_add(1),
                Severity::Warn => warnings = warnings.saturating_add(1),
            }
        }

        let status = if errors == 0 {
            Status::Pass
        } else {
            Status::Fail
        };

        Self {
            schema: 1,
            command: String::from(command),
            status,
            findings,
            summary: Summary {
                errors,
                warnings,
                duration_ms,
            },
            receipt: None,
        }
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        if self.findings.is_empty() {
            return format!("OK {} (0 errors, 0 warnings)\n", self.command);
        }

        let mut out = String::new();
        for finding in &self.findings {
            let label = match finding.severity {
                Severity::Error => "VIOLATION ",
                Severity::Warn => "WARNING   ",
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
        out
    }
}
