use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;

use strict_check::cli::Cli;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();

    let output = match strict_check::run(cli, is_tty) {
        Ok(output) => output,
        Err(err) => {
            report_stderr(&format!("strict-check: {err}\n"));
            return ExitCode::FAILURE;
        }
    };

    if !output.stdout.is_empty()
        && let Err(err) = stdout.lock().write_all(output.stdout.as_bytes())
    {
        report_stderr(&format!("strict-check: failed to write stdout: {err}\n"));
        return ExitCode::FAILURE;
    }
    if !output.stderr.is_empty() {
        report_stderr(&output.stderr);
    }
    ExitCode::from(output.exit_code)
}

fn report_stderr(message: &str) {
    let mut stderr = io::stderr().lock();
    if stderr.write_all(message.as_bytes()).is_err() {
        // Stderr itself failed; nothing further can be reported without panicking.
    }
}
