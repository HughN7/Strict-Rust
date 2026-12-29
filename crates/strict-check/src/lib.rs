pub mod add_crate;
pub mod cli;
pub mod clippy;
pub mod config;
pub mod deps;
pub mod env_scrub;
pub mod explain;
pub mod fast;
pub mod hardened;
pub mod init;
pub mod mutants;
mod mutants_diff;
pub mod nextest;
pub mod output;
pub mod policy;
pub mod proof;
pub mod receipt;
pub mod scanner;
mod sparse_index;
pub mod spec_lint;
mod spec_md;
mod spec_vague;
pub mod verify;
mod verify_diff;
mod verify_git;
mod verify_mods;
mod verify_mods_roots;
mod waiver;

use std::env;

use thiserror::Error;

use crate::cli::{Cli, Command, OutputFormat};
use crate::output::{Report, Status};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: u8,
}

#[derive(Debug, Error)]
pub enum StrictCheckError {
    #[error("failed to serialize JSON output: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
}

pub fn run(cli: Cli, stdout_is_terminal: bool) -> Result<RunOutput, StrictCheckError> {
    let format = cli.format.unwrap_or(if stdout_is_terminal {
        OutputFormat::Text
    } else {
        OutputFormat::Json
    });
    let report = dispatch_report_command(&cli.command)?;
    let exit_code = if matches!(report.status, Status::Pass) {
        0
    } else {
        1
    };
    let stdout = render_report(&report, format)?;

    Ok(RunOutput {
        stdout,
        stderr: String::new(),
        exit_code,
    })
}

fn dispatch_report_command(command: &Command) -> Result<Report, StrictCheckError> {
    match command {
        Command::Init => Ok(init::run_init(&env::current_dir()?)),
        Command::Fast => Ok(fast::run_fast(&env::current_dir()?)),
        Command::Add { crate_name, dev } => {
            Ok(add_crate::run_add(&env::current_dir()?, crate_name, *dev))
        }
        Command::Verify {
            base,
            ci,
            allow_protected_changes,
        } => Ok(verify::run_verify(
            &env::current_dir()?,
            base,
            *ci,
            *allow_protected_changes,
        )),
        Command::Explain { rule_id } => Ok(explain::run_explain(rule_id)),
    }
}

fn render_report(report: &Report, format: OutputFormat) -> Result<String, StrictCheckError> {
    match format {
        OutputFormat::Json => Ok(format!("{}\n", report.render_json()?)),
        OutputFormat::Text => Ok(if let Some(receipt) = &report.receipt {
            receipt.render_text()
        } else {
            report.render_text()
        }),
    }
}
