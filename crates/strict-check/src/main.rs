use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use clap::Parser;

use strict_check::cli::Cli;

fn report_stderr(message: &str) {
    let mut stderr = io::stderr().lock();
    if stderr.write_all(message.as_bytes()).is_err() {
        // Stderr itself failed; nothing further can be reported without panicking.
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = io::stdout();
    let is_tty = stdout.is_terminal();

    match strict_check::run(cli, is_tty) {
        Ok(out) => {
            if !out.stdout.is_empty() {
                let mut handle = stdout.lock();
                if let Err(err) = handle.write_all(out.stdout.as_bytes()) {
                    report_stderr(&format!("strict-check: failed to write stdout: {err}\n"));
                    return ExitCode::FAILURE;
                }
            }
            if !out.stderr.is_empty() {
                report_stderr(&out.stderr);
            }
            ExitCode::from(out.exit_code)
        }
        Err(err) => {
            report_stderr(&format!("strict-check: {err}\n"));
            ExitCode::FAILURE
        }
    }
}
