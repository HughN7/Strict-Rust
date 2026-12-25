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
pub mod hook;
pub mod init;
pub mod lock;
pub mod mutants;
pub mod nextest;
pub mod output;
pub mod policy;
pub mod receipt;
pub mod review;
pub mod scanner;
pub mod verify;

use std::env;

use thiserror::Error;

use crate::cli::{Cli, Command, OutputFormat};
use crate::output::Status;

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

    match &cli.command {
        Command::Hook { role, tool, record } => {
            let cwd = env::current_dir()?;
            return Ok(hook::run_hook(&cwd, *role, *tool, record.as_deref()));
        }
        Command::Fast { hook: true, tool } => {
            let cwd = env::current_dir()?;
            return Ok(fast::run_fast_hook(&cwd, *tool));
        }
        Command::Run {
            role,
            engine,
            command,
        } => {
            let cwd = env::current_dir()?;
            return Ok(container::run_container(&cwd, *role, *engine, command));
        }
        Command::Init { .. }
        | Command::Fast {
            hook: false,
            tool: _,
        }
        | Command::Lock
        | Command::Add { .. }
        | Command::Verify { .. }
        | Command::Explain { .. } => {}
    }

    let report = match &cli.command {
        Command::Init { agents } => {
            let cwd = env::current_dir()?;
            init::run_init(&cwd, agents.as_deref())
        }
        Command::Fast {
            hook: false,
            tool: _,
        } => {
            let cwd = env::current_dir()?;
            fast::run_fast(&cwd)
        }
        Command::Lock => {
            let cwd = env::current_dir()?;
            lock::run_lock(&cwd)
        }
        Command::Add { crate_name, dev } => {
            let cwd = env::current_dir()?;
            add_crate::run_add(&cwd, crate_name, *dev)
        }
        Command::Verify { base, ci } => {
            let cwd = env::current_dir()?;
            verify::run_verify(&cwd, base, *ci)
        }
        Command::Explain { rule_id } => explain::run_explain(rule_id),
        Command::Fast {
            hook: true,
            tool: _,
        }
        | Command::Hook { .. }
        | Command::Run { .. } => {
            // Unreachable due to early return above.
            explain::run_explain("SR-UNKNOWN")
        }
    };

    let exit_code = if matches!(report.status, Status::Pass) {
        0
    } else {
        1
    };

    let stdout = match format {
        OutputFormat::Json => format!("{}\n", report.render_json()?),
        OutputFormat::Text => {
            if let Some(receipt) = &report.receipt {
                receipt.render_text()
            } else {
                report.render_text()
            }
        }
    };

    Ok(RunOutput {
        stdout,
        stderr: String::new(),
        exit_code,
    })
}
