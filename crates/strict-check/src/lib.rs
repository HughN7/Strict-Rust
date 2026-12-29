pub mod adapters;
pub mod add_crate;
pub mod cli;
pub mod clippy;
pub mod config;
pub mod container;
pub mod deps;
pub mod env_scrub;
pub mod explain;
pub mod fast;
pub mod hardened;
pub mod hook;
mod hook_parse;
pub mod hook_policy;
pub mod init;
pub mod lock;
pub mod mutants;
mod mutants_diff;
pub mod nextest;
pub mod output;
pub mod policy;
pub mod proof;
pub mod receipt;
pub mod review;
pub mod scanner;
mod sparse_index;
pub mod spec_lint;
pub mod spec_review;
mod spec_vague;
pub mod verify;
mod verify_git;
mod verify_lock;
mod verify_mods;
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
    if let Some(direct) = dispatch_direct_command(&cli.command)? {
        return Ok(direct);
    }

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

fn dispatch_direct_command(command: &Command) -> Result<Option<RunOutput>, StrictCheckError> {
    match command {
        Command::Hook { role, tool, record } => {
            let cwd = env::current_dir()?;
            Ok(Some(hook::run_hook(&cwd, *role, *tool, record.as_deref())))
        }
        Command::Fast { hook: true, tool } => {
            let cwd = env::current_dir()?;
            Ok(Some(fast::run_fast_hook(&cwd, *tool)))
        }
        Command::Run {
            role,
            engine,
            command,
        } => {
            let cwd = env::current_dir()?;
            Ok(Some(container::run_container(
                &cwd, *role, *engine, command,
            )))
        }
        Command::Init { .. }
        | Command::Fast {
            hook: false,
            tool: _,
        }
        | Command::Lock
        | Command::Add { .. }
        | Command::Verify { .. }
        | Command::Explain { .. } => Ok(None),
    }
}

fn dispatch_report_command(command: &Command) -> Result<Report, StrictCheckError> {
    match command {
        Command::Init { agents } => Ok(init::run_init(&env::current_dir()?, agents.as_deref())),
        Command::Fast {
            hook: false,
            tool: _,
        } => Ok(fast::run_fast(&env::current_dir()?)),
        Command::Lock => Ok(lock::run_lock(&env::current_dir()?)),
        Command::Add { crate_name, dev } => {
            Ok(add_crate::run_add(&env::current_dir()?, crate_name, *dev))
        }
        Command::Verify { base, ci } => Ok(verify::run_verify(&env::current_dir()?, base, *ci)),
        Command::Explain { rule_id } => Ok(explain::run_explain(rule_id)),
        Command::Fast {
            hook: true,
            tool: _,
        }
        | Command::Hook { .. }
        | Command::Run { .. } => Ok(explain::run_explain("SR-UNKNOWN")),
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
