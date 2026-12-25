use crate::cli::Role;

const BUILDER_SHELL_FORBIDDEN: &[&str] = &[
    "strict-rust", "tests.rs", "tests", "cargo.toml", "cargo.lock", "clippy.toml",
    ".clippy.toml", "deny.toml", "rust-toolchain.toml", "build.rs", "benches", "examples",
    "proptest-regressions", "review", "spec", ".git", ".cargo", ".config", ".codex",
    ".claude", ".agents", "agents.md", "claude.md", "shim-",
];

const VERIFIER_SHELL_FORBIDDEN: &[&str] = &[
    "strict-rust", "cargo.toml", "cargo.lock", "clippy.toml", ".clippy.toml", "deny.toml",
    "rust-toolchain.toml", "build.rs", "benches", "examples", "review", ".git", ".cargo",
    ".config", ".codex", ".claude", ".agents", "agents.md", "claude.md", "shim-",
];

const REVIEWER_SHELL_FORBIDDEN: &[&str] = &[
    "strict-rust", "crates", "src/", "src\\", "tests", "spec", "cargo.toml", "cargo.lock",
    "clippy.toml", ".clippy.toml", "deny.toml", "rust-toolchain.toml", "build.rs", "benches",
    "examples", "proptest-regressions", ".git", ".config", ".codex", ".claude", ".agents",
    "agents.md", "claude.md",
];

const SPEC_AUTHOR_SHELL_FORBIDDEN: &[&str] = &[
    "crates", "src/", "src\\", "tests", "review", "strict-rust", "cargo.toml", "cargo.lock",
    "clippy.toml", ".clippy.toml", "deny.toml", "rust-toolchain.toml", "build.rs", "benches",
    "examples", "proptest-regressions", ".git", ".cargo", ".config", ".codex", ".claude",
    ".agents", "agents.md", "claude.md", "shim-",
];

const SPEC_REVIEWER_EXTRA_FORBIDDEN: &[&str] = &[".cargo", "mutants.toml"];

pub fn evaluate_shell_command(role: Role, command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err(String::from("empty shell command"));
    }
    let lower = command.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
    let unquoted: String = lower
        .chars()
        .filter(|ch| *ch != '\'' && *ch != '"' && *ch != '`')
        .collect();

    reject_always_forbidden_shell(&lower, &unquoted)?;
    let has_writer = has_shell_write_or_redirect(&lower, &unquoted);

    match role {
        Role::Builder => {
            if has_writer {
                return Err(String::from(
                    "shell redirection or file-mutating command is blocked for Builder",
                ));
            }
            reject_forbidden_tokens(&lower, &unquoted, BUILDER_SHELL_FORBIDDEN)
        }
        Role::Verifier => {
            reject_forbidden_tokens(&lower, &unquoted, VERIFIER_SHELL_FORBIDDEN)?;
            if has_writer {
                check_role_write_targets(role, &unquoted)?;
            }
            Ok(())
        }
        Role::Reviewer => {
            reject_forbidden_tokens(&lower, &unquoted, REVIEWER_SHELL_FORBIDDEN)?;
            if has_writer {
                check_role_write_targets(role, &unquoted)?;
            }
            Ok(())
        }
        Role::SpecAuthor => {
            if has_writer || has_shell_chaining_or_copy_move(&lower, &unquoted) {
                return Err(String::from(
                    "shell redirection, chaining, or file-mutating command is blocked for SpecAuthor",
                ));
            }
            reject_forbidden_tokens(&lower, &unquoted, SPEC_AUTHOR_SHELL_FORBIDDEN)
        }
        Role::SpecReviewer => {
            if has_writer || has_shell_chaining_or_copy_move(&lower, &unquoted) {
                return Err(String::from(
                    "shell redirection, chaining, or file-mutating command is blocked for SpecReviewer",
                ));
            }
            reject_forbidden_tokens(&lower, &unquoted, REVIEWER_SHELL_FORBIDDEN)?;
            reject_forbidden_tokens(&lower, &unquoted, SPEC_REVIEWER_EXTRA_FORBIDDEN)
        }
    }
}

fn reject_always_forbidden_shell(lower: &str, unquoted: &str) -> Result<(), String> {
    if contains_ordered_words(unquoted, "git", "push") {
        return Err(String::from("shell command attempts forbidden `git push`"));
    }
    if contains_ordered_words(unquoted, "cargo", "publish") {
        return Err(String::from("shell command attempts forbidden `cargo publish`"));
    }
    for needle in ["python -c", "python3 -c", "node -e"] {
        if lower.contains(needle) || unquoted.contains(needle) {
            return Err(format!("shell command uses forbidden inline writer `{needle}`"));
        }
    }
    if (has_command_token(unquoted, "python") || has_command_token(unquoted, "python3"))
        && unquoted.split_whitespace().any(|tok| tok == "-c")
    {
        return Err(String::from("shell command uses forbidden inline python `-c`"));
    }
    if has_command_token(unquoted, "node")
        && unquoted.split_whitespace().any(|tok| tok == "-e" || tok == "--eval")
    {
        return Err(String::from("shell command uses forbidden inline node `-e`"));
    }
    if has_command_token(unquoted, "pwsh") || has_command_token(unquoted, "powershell") {
        return Err(String::from("shell command invokes forbidden PowerShell subprocess"));
    }
    Ok(())
}

fn has_shell_write_or_redirect(lower: &str, unquoted: &str) -> bool {
    let without_fd_dup = lower.replace("2>&1", "").replace("1>&2", "");
    if without_fd_dup.contains('>') {
        return true;
    }
    if unquoted.contains("sed -i")
        || (has_command_token(unquoted, "sed")
            && unquoted
                .split_whitespace()
                .any(|tok| tok.starts_with("-i") || tok.starts_with("--in-place")))
    {
        return true;
    }
    has_command_token(unquoted, "tee")
}

fn has_shell_chaining_or_copy_move(lower: &str, unquoted: &str) -> bool {
    let without_fd_dup = lower.replace("2>&1", "").replace("1>&2", "");
    if without_fd_dup.contains("&&")
        || without_fd_dup.contains("||")
        || without_fd_dup.contains(';')
        || without_fd_dup.contains('|')
    {
        return true;
    }
    has_command_token(unquoted, "cp") || has_command_token(unquoted, "mv")
}

fn reject_forbidden_tokens(lower: &str, unquoted: &str, forbidden: &[&str]) -> Result<(), String> {
    for needle in forbidden {
        if lower.contains(needle) || unquoted.contains(needle) {
            return Err(format!("shell command references protected token `{needle}`"));
        }
    }
    Ok(())
}

fn check_role_write_targets(role: Role, unquoted: &str) -> Result<(), String> {
    match role {
        Role::Builder => Ok(()),
        Role::Verifier => {
            let targets_src = unquoted.contains("src/") || unquoted.contains("src\\");
            let targets_src_tests = unquoted.contains("tests.rs")
                || unquoted.contains("/tests/")
                || unquoted.contains("\\tests\\")
                || unquoted.contains("/tests ")
                || unquoted.contains("\\tests ");
            if targets_src && !targets_src_tests {
                return Err(String::from(
                    "Verifier shell write command cannot target non-test `src/` files",
                ));
            }
            if !(unquoted.contains("tests")
                || unquoted.contains("spec")
                || unquoted.contains("proptest-regressions"))
            {
                return Err(String::from(
                    "Verifier shell write command targets file outside Verifier scope",
                ));
            }
            Ok(())
        }
        Role::Reviewer => {
            if unquoted.contains("spec-") {
                return Err(String::from(
                    "Reviewer shell write command cannot target `review/spec-*` files",
                ));
            }
            if !(unquoted.contains("review/")
                || unquoted.contains("review\\")
                || unquoted.contains(".cargo/mutants.toml")
                || unquoted.contains(".cargo\\mutants.toml"))
            {
                return Err(String::from(
                    "Reviewer shell write command targets file outside Reviewer scope",
                ));
            }
            Ok(())
        }
        Role::SpecAuthor | Role::SpecReviewer => Err(String::from(
            "shell file-mutating commands are blocked for this role",
        )),
    }
}

fn contains_ordered_words(text: &str, first: &str, second: &str) -> bool {
    let mut words = text.split_whitespace().map(|token| {
        token
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(token)
            .trim_end_matches(".exe")
    });
    words.any(|word| word == first) && words.any(|word| word == second)
}

fn has_command_token(text: &str, cmd: &str) -> bool {
    text.split_whitespace().any(|token| {
        let trimmed = token.trim_start_matches(['|', ';', '&', '(']);
        let base = trimmed
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(trimmed)
            .trim_end_matches(".exe");
        base == cmd
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_shell_command_allows_clean_and_blocks_bypasses() {
        for ok_cmd in [
            "cargo check", "cargo check --all-targets", "cargo clippy --all-targets --all-features",
            "cargo clippy 2>&1", "cargo nextest run", "cargo nextest list", "strict-check fast",
            "git status", "git diff", "echo ok",
        ] {
            assert!(evaluate_shell_command(Role::Builder, ok_cmd).is_ok(), "{ok_cmd}");
        }
        for bad_builder in [
            "git   push origin main", "cargo\tpublish", "git -C . push", "ls .cargo",
            "cat .clippy.toml", "cat clippy.toml", "touch crates/app-core/build.rs",
            "ls crates/app-core/benches", "ls crates/app-core/examples",
            "ls proptest-regressions", "ls .config", "ls crates/app-core/tests",
            "cat review/001.json", "cat spec/behaviour.md", "cat strict-rust.toml",
            "echo x > crates/app-core/src/lib.rs", "echo x >> crates/app-core/src/lib.rs",
            "sed -i 's/a/b/' crates/app-core/src/lib.rs", "cargo check | tee out.txt",
            "python -c \"open('x','w')\"", "python3 -c \"open('x','w')\"",
            "node -e \"require('fs').writeFileSync('x','')\"",
            "pwsh -Command Set-Content x y", "powershell -Command Set-Content x y",
        ] {
            assert!(evaluate_shell_command(Role::Builder, bad_builder).is_err(), "{bad_builder}");
        }
        assert!(evaluate_shell_command(Role::Verifier, "echo '// ok' > crates/app-core/tests/behaviour.rs").is_ok());
        assert!(evaluate_shell_command(Role::Verifier, "echo '// bad' > crates/app-core/src/lib.rs").is_err());
        assert!(evaluate_shell_command(Role::Verifier, "sed -i 's/a/b/' crates/app-core/src/lib.rs").is_err());
        assert!(evaluate_shell_command(Role::Reviewer, "echo '{}' > review/001.json").is_ok());
        assert!(evaluate_shell_command(Role::Reviewer, "echo x > crates/app-core/src/lib.rs").is_err());
    }
}
