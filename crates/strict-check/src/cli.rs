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

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a new Strict Rust project from the template.
    Init,
    /// Run fast local checks (policy, scanner, clippy, nextest).
    Fast,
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
        /// Downgrade SR-T-PROTECTED findings to warnings for reviewed spec/test/policy PRs.
        #[arg(long)]
        allow_protected_changes: bool,
    },
    /// Print the purpose and fix hint for a rule ID.
    Explain { rule_id: String },
}

impl Command {
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Fast => "fast",
            Self::Add { .. } => "add",
            Self::Verify { .. } => "verify",
            Self::Explain { .. } => "explain",
        }
    }
}
