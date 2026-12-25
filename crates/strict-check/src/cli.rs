use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "strict-check",
    version,
    about = "Strict Rust policy, testing, and verification harness"
)]
pub struct Cli {
    /// Output format; defaults to JSON when stdout is not a terminal.
    #[arg(long, global = true, value_enum)]
    pub format: Option<OutputFormat>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentTool {
    Claude,
    Codex,
    Antigravity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Role {
    Builder,
    Verifier,
    Reviewer,
    SpecAuthor,
    SpecReviewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ContainerEngine {
    Docker,
    Podman,
    Bwrap,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a new Strict Rust project from the template.
    Init {
        #[arg(long, value_delimiter = ',')]
        agents: Option<Vec<AgentTool>>,
    },
    /// Run fast local checks (policy, scanner, clippy, nextest).
    Fast {
        #[arg(long)]
        hook: bool,
        #[arg(long, value_enum)]
        tool: Option<AgentTool>,
    },
    /// Evaluate a tool pre-edit hook payload from stdin.
    Hook {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long, value_enum)]
        tool: AgentTool,
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Record protected file hashes, test names, and scenario IDs into strict-rust.lock.
    Lock,
    /// Add a vetted catalog crate at the newest version meeting min_publish_age_days.
    Add {
        crate_name: String,
        #[arg(long)]
        dev: bool,
    },
    /// Run full verification against a base git ref and emit the receipt.
    Verify {
        #[arg(long)]
        base: String,
        #[arg(long)]
        ci: bool,
    },
    /// Run an agent command inside a container with protected paths mounted read-only.
    Run {
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long, value_enum)]
        engine: Option<ContainerEngine>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Print the purpose and fix hint for a rule ID.
    Explain { rule_id: String },
}

impl Command {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Init { .. } => "init",
            Self::Fast { .. } => "fast",
            Self::Hook { .. } => "hook",
            Self::Lock => "lock",
            Self::Add { .. } => "add",
            Self::Verify { .. } => "verify",
            Self::Run { .. } => "run",
            Self::Explain { .. } => "explain",
        }
    }
}
