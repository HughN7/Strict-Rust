use std::io::{self, Write};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "app-cli", version, about = "Strict Rust template CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Add two u32 counts, failing on overflow.
    Add { a: u32, b: u32 },
    /// Parse a decimal u32 count.
    Parse { input: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Add { a, b } => app_core::add(a, b),
        Command::Parse { input } => app_core::parse_count(&input),
    };

    match outcome {
        Ok(value) => {
            if write_line(io::stdout().lock(), &value.to_string()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if write_line(io::stderr().lock(), &err.to_string()).is_err() {
                // Stderr write failed; still return failure exit code.
            }
            ExitCode::FAILURE
        }
    }
}

fn write_line(mut writer: impl Write, line: &str) -> Result<(), io::Error> {
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")
}
