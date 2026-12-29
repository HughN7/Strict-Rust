use crate::cli::Role;

use super::{
    ALWAYS_DENIED, REVIEWER_DENIED, REVIEWER_WRITABLE, SPEC_AUTHOR_DENIED, SPEC_REVIEWER_DENIED,
    VERIFIER_DENIED, VERIFIER_WRITABLE, build_role_globset, is_single_segment_spec_review,
};

const BANNED_PROGRAMS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "cmd", "pwsh", "powershell",
    "python", "python2", "python3", "perl", "ruby", "node", "deno", "bun", "env", "awk", "gawk",
    "sed", "tee", "cp", "mv", "rm", "rmdir", "dd", "ln", "touch", "truncate", "chmod", "chown",
    "find", "xargs", "tar", "unzip", "curl", "wget", "eval", "exec", "source",
];

const FORBIDDEN_GIT_FLAGS: &[&str] = &[
    "--output",
    "-o",
    "--ext-diff",
    "-c",
    "-C",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--config-env",
];

const BUILDER_SHELL_FORBIDDEN: &[&str] = &[
    "strict-rust.toml",
    "strict-rust.lock",
    "strict-rust.waivers",
    "tests.rs",
    "tests/",
    "behaviour.rs",
    "spec/",
    "review/",
    "cargo.toml",
    "cargo.lock",
    "clippy.toml",
    ".clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "build.rs",
    "proptest-regressions",
    ".git",
    ".cargo",
    ".config",
    ".gitignore",
    ".codex",
    ".claude",
    ".agents",
    "agents.md",
    "claude.md",
    "shim-",
];

pub fn evaluate_shell_command(role: Role, command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err(String::from("empty shell command"));
    }
    reject_shell_metachars(command)?;
    let trimmed = strip_trailing_fd_dup(command.trim());
    let (cmd_part, redirect_target) = split_single_redirect(trimmed)?;
    let tokens = tokenize_simple_command(cmd_part)?;
    let Some(program_raw) = tokens.first() else {
        return Err(String::from("empty shell command"));
    };
    let program = normalize_program_name(program_raw);
    if BANNED_PROGRAMS.contains(&program.as_str()) {
        return Err(format!("shell command invokes forbidden program `{program}`"));
    }

    if let Some(target) = redirect_target {
        validate_shell_redirect(role, &program, target)?;
    }

    if program == "cargo" {
        let sub1 = tokens.get(1).map(|tok| tok.to_ascii_lowercase());
        let is_check_or_clippy = matches!(sub1.as_deref(), Some("check" | "clippy"));
        check_cargo_flags(sub1.as_deref(), is_check_or_clippy, tokens.get(1..).unwrap_or(&[]))?;
    }
    check_role_allowlist(role, &program, &tokens)?;
    check_role_forbidden_tokens(role, command)
}

fn reject_shell_metachars(command: &str) -> Result<(), String> {
    for ch in ['\n', '\r', '\0', '`', ';', '|', '<', '\\'] {
        if command.contains(ch) {
            return Err(format!("shell command contains forbidden character `{ch:?}`"));
        }
    }
    for seq in ["$(", "${", "&&", "||", ">>", "<(", ">("] {
        if command.contains(seq) {
            return Err(format!("shell command contains forbidden shell operator `{seq}`"));
        }
    }
    check_quotes_and_unquoted_escapes(command)
}

fn check_quotes_and_unquoted_escapes(command: &str) -> Result<(), String> {
    let mut in_single = false;
    let mut in_double = false;
    for ch in command.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && (ch == '\\' || ch == '#') {
            return Err(format!("shell command contains forbidden unquoted `{ch}`"));
        }
    }
    if in_single || in_double {
        return Err(String::from("shell command contains unclosed quote"));
    }
    Ok(())
}

fn strip_trailing_fd_dup(command: &str) -> &str {
    for suffix in [" 2>&1", " 1>&2"] {
        if let Some(stripped) = command.strip_suffix(suffix) {
            return stripped.trim_end();
        }
    }
    command
}

fn split_single_redirect(command: &str) -> Result<(&str, Option<&str>), String> {
    let positions = unquoted_char_positions(command, '>');
    if positions.is_empty() {
        if !unquoted_char_positions(command, '&').is_empty() {
            return Err(String::from("shell command contains forbidden `&` operator"));
        }
        return Ok((command, None));
    }
    if positions.len() > 1 {
        return Err(String::from("multiple shell redirections are forbidden"));
    }
    let Some(pos) = positions.first().copied() else {
        return Ok((command, None));
    };
    let left = command.get(..pos).unwrap_or("").trim_end();
    let right = command.get(pos.saturating_add(1)..).unwrap_or("").trim();
    if left.is_empty() || right.is_empty() || !unquoted_char_positions(command, '&').is_empty() {
        return Err(String::from("invalid shell redirection syntax"));
    }
    if left.ends_with('2') || left.ends_with('1') || left.ends_with('&') {
        return Err(String::from("non-standard file-descriptor redirection is forbidden"));
    }
    Ok((left, Some(right)))
}

fn unquoted_char_positions(command: &str, needle: char) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in command.char_indices() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if !in_single && !in_double && ch == needle {
            positions.push(idx);
        }
    }
    positions
}

fn validate_shell_redirect(role: Role, program: &str, raw_target: &str) -> Result<(), String> {
    if !matches!(role, Role::Verifier | Role::Reviewer) {
        return Err(String::from("shell redirection is blocked for this role"));
    }
    if program != "echo" {
        return Err(String::from("shell redirection is permitted only with `echo`"));
    }
    let target_tokens = tokenize_simple_command(raw_target)?;
    if target_tokens.len() != 1 {
        return Err(String::from("redirect target must be a single path token"));
    }
    let Some(target) = target_tokens.first() else {
        return Err(String::from("missing redirect target"));
    };
    validate_redirect_path_for_role(role, target)
}

fn tokenize_simple_command(cmd_part: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in cmd_part.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        let is_sep = ch.is_ascii_whitespace() && !in_single && !in_double;
        if is_sep && has_token {
            tokens.push(std::mem::take(&mut current));
            has_token = false;
        } else if !is_sep {
            has_token = true;
            current.push(ch);
        }
    }
    if has_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(String::from("empty shell command"));
    }
    Ok(tokens)
}

fn normalize_program_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

fn validate_redirect_path_for_role(role: Role, raw_target: &str) -> Result<(), String> {
    super::reject_unsafe_raw_path(raw_target)?;
    let normalized = raw_target
        .trim_start_matches("./")
        .trim_start_matches(".\\")
        .replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(String::from("shell redirect target must be a relative path"));
    }
    let always = build_role_globset(ALWAYS_DENIED, false)?;
    if always.is_match(&normalized) {
        return Err(format!("shell redirect target `{normalized}` is protected"));
    }
    match role {
        Role::Verifier => check_target_globs(&normalized, VERIFIER_WRITABLE, VERIFIER_DENIED, false),
        Role::Reviewer => {
            if normalized.to_ascii_lowercase().contains("spec-") {
                return Err(String::from("Reviewer cannot redirect into `review/spec-*`"));
            }
            if normalized.eq_ignore_ascii_case(".cargo/mutants.toml") {
                return Ok(());
            }
            check_target_globs(&normalized, REVIEWER_WRITABLE, REVIEWER_DENIED, false)
        }
        Role::Builder | Role::SpecAuthor | Role::SpecReviewer => {
            Err(String::from("shell redirection is forbidden for this role"))
        }
    }
}

fn check_target_globs(
    rel: &str,
    writable_pats: &[&str],
    denied_pats: &[&str],
    literal_sep: bool,
) -> Result<(), String> {
    let denied = build_role_globset(denied_pats, false)?;
    if denied.is_match(rel) {
        return Err(format!("shell redirect target `{rel}` is denied"));
    }
    let writable = build_role_globset(writable_pats, literal_sep)?;
    if !writable.is_match(rel) {
        return Err(format!("shell redirect target `{rel}` is outside writable scope"));
    }
    if literal_sep && !is_single_segment_spec_review(rel) {
        return Err(String::from("target must be single-segment review/spec-*.json"));
    }
    Ok(())
}

fn check_role_allowlist(role: Role, program: &str, tokens: &[String]) -> Result<(), String> {
    let sub1 = tokens.get(1).map(|tok| tok.to_ascii_lowercase());
    let sub2 = tokens.get(2).map(|tok| tok.to_ascii_lowercase());
    let rest = tokens.get(1..).unwrap_or(&[]);
    if program == "git" && matches!(sub1.as_deref(), Some("status" | "diff")) {
        return reject_dangerous_git_args(rest);
    }
    let kind = classify_allowlist_cmd(program, sub1.as_deref(), sub2.as_deref());
    if !role_allows_cmd_kind(role, kind) {
        return Err(format!("shell command `{program}` is not on the allowlist for this role"));
    }
    Ok(())
}

fn check_cargo_flags(
    sub1: Option<&str>,
    is_check_or_clippy: bool,
    rest: &[String],
) -> Result<(), String> {
    if has_cargo_config_override(rest) {
        return Err(String::from("cargo `--config`, `-Z`, `--target-dir`, or `--manifest-path` override is forbidden"));
    }
    if sub1 == Some("nextest") && has_nextest_config_override(rest) {
        return Err(String::from("cargo nextest config/profile/archive/metadata override flags are forbidden in hook mode"));
    }
    if is_check_or_clippy && has_cargo_fix_flag(rest) {
        return Err(String::from("cargo `--fix` and related dirty-worktree flags are forbidden in hook mode"));
    }
    check_cargo_passthrough_args(is_check_or_clippy, rest)
}

#[derive(Clone, Copy)]
enum ShellCmdKind {
    CargoCheck,
    CargoClippy,
    NextestList,
    NextestRun,
    StrictCheck,
    Echo,
    Other,
}

fn classify_allowlist_cmd(program: &str, sub1: Option<&str>, sub2: Option<&str>) -> ShellCmdKind {
    if program == "cargo" {
        return match (sub1, sub2) {
            (Some("check"), _) => ShellCmdKind::CargoCheck,
            (Some("clippy"), _) => ShellCmdKind::CargoClippy,
            (Some("nextest"), Some("list")) => ShellCmdKind::NextestList,
            (Some("nextest"), Some("run")) => ShellCmdKind::NextestRun,
            _ => ShellCmdKind::Other,
        };
    }
    if program == "strict-check" && matches!(sub1, Some("fast" | "explain")) {
        return ShellCmdKind::StrictCheck;
    }
    if program == "echo" {
        return ShellCmdKind::Echo;
    }
    ShellCmdKind::Other
}

fn role_allows_cmd_kind(role: Role, kind: ShellCmdKind) -> bool {
    match role {
        Role::Builder | Role::Verifier => !matches!(kind, ShellCmdKind::Other),
        Role::Reviewer => matches!(
            kind,
            ShellCmdKind::NextestList | ShellCmdKind::StrictCheck | ShellCmdKind::Echo
        ),
        Role::SpecAuthor => matches!(kind, ShellCmdKind::CargoCheck | ShellCmdKind::StrictCheck),
        Role::SpecReviewer => matches!(kind, ShellCmdKind::StrictCheck),
    }
}

fn reject_dangerous_git_args(args: &[String]) -> Result<(), String> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        let is_bad = FORBIDDEN_GIT_FLAGS.iter().any(|flag| {
            lower == *flag
                || lower.starts_with(&format!("{flag}="))
                || (*flag == "-o" && lower.starts_with("-o"))
        });
        if is_bad {
            return Err(format!("git argument `{arg}` is forbidden"));
        }
    }
    Ok(())
}

fn has_cargo_config_override(args: &[String]) -> bool {
    args.iter().any(|arg| {
        if short_cluster_has_any(arg, &['Z', 'z', 'm', 'C'], &['p', 'j', 'F', 'E']) {
            return true;
        }
        let lower = arg.to_ascii_lowercase();
        lower == "--config"
            || lower.starts_with("--config=")
            || lower == "--target-dir"
            || lower.starts_with("--target-dir=")
            || lower == "--manifest-path"
            || lower.starts_with("--manifest-path=")
    })
}

fn has_nextest_config_override(args: &[String]) -> bool {
    const FORBIDDEN: &[&str] = &[
        "--config-file",
        "--user-config-file",
        "--tool-config-file",
        "--profile",
        "--archive-file",
        "--cargo-metadata",
        "--binaries-metadata",
        "--workspace-remap",
        "--target-dir-remap",
        "--override-version-check",
    ];
    args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| {
        if short_cluster_has_any(arg, &['P'], &['p', 'j', 'F', 'E', 'n']) {
            return true;
        }
        let lower = arg.to_ascii_lowercase();
        FORBIDDEN.iter().any(|flag| {
            lower == *flag || lower.starts_with(&format!("{flag}="))
        })
    })
}

fn short_cluster_has_any(arg: &str, forbidden: &[char], value_flags: &[char]) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('-') {
        return false;
    }
    for ch in rest.chars() {
        if forbidden.contains(&ch) {
            return true;
        }
        if value_flags.contains(&ch) {
            return false;
        }
    }
    false
}

fn has_cargo_fix_flag(args: &[String]) -> bool {
    args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| {
        let lower = arg.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "--fix" | "--allow-dirty" | "--allow-staged" | "--allow-no-vcs" | "--broken-code"
        ) || lower.starts_with("--fix=")
            || lower.starts_with("--allow-dirty=")
            || lower.starts_with("--allow-staged=")
            || lower.starts_with("--allow-no-vcs=")
            || lower.starts_with("--broken-code=")
    })
}

fn check_cargo_passthrough_args(is_check_or_clippy: bool, args: &[String]) -> Result<(), String> {
    let Some(dd_pos) = args.iter().position(|arg| arg == "--") else {
        return Ok(());
    };
    let rest = args.get(dd_pos.saturating_add(1)..).unwrap_or(&[]);
    if is_check_or_clippy {
        return validate_check_passthrough(rest);
    }
    if let Some(bad) = rest
        .iter()
        .find(|arg| arg.starts_with('@') || arg.starts_with("-o") || arg.starts_with("--out-dir"))
    {
        return Err(format!("forbidden cargo passthrough argument `{bad}`"));
    }
    Ok(())
}

fn validate_check_passthrough(rest: &[String]) -> Result<(), String> {
    let mut skip_next = false;
    for arg in rest {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(arg.as_str(), "-D" | "-W" | "-F" | "--deny" | "--warn" | "--forbid") {
            skip_next = true;
            continue;
        }
        if !arg.starts_with("-D") && !arg.starts_with("-W") && !arg.starts_with("-F") {
            return Err(format!("forbidden rustc/clippy passthrough argument `{arg}`"));
        }
    }
    Ok(())
}

fn check_role_forbidden_tokens(role: Role, command: &str) -> Result<(), String> {
    let lower = command.to_ascii_lowercase();
    let needles: &[&str] = match role {
        Role::Builder => BUILDER_SHELL_FORBIDDEN,
        Role::Verifier => &["strict-rust.", "cargo.toml", "cargo.lock", "clippy.toml", ".clippy.toml", "deny.toml", "rust-toolchain.toml", ".git", ".cargo", ".config", ".gitignore", "src/lib.rs", "src/main.rs"],
        Role::Reviewer => &["strict-rust.", "cargo.toml", "cargo.lock", "clippy.toml", ".clippy.toml", "deny.toml", "rust-toolchain.toml", ".git", ".config", ".gitignore", "spec-", "crates/", "spec/"],
        Role::SpecAuthor => SPEC_AUTHOR_DENIED,
        Role::SpecReviewer => SPEC_REVIEWER_DENIED,
    };
    for needle in needles {
        let clean = needle.trim_end_matches("/**").trim_end_matches('*');
        if !clean.is_empty() && lower.contains(clean) {
            return Err(format!("shell command references protected token `{clean}`"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_shell_command_allows_clean_and_blocks_bypasses() {
        for ok_cmd in [
            "cargo check",
            "cargo check --all-targets",
            "cargo clippy --all-targets --all-features",
            "cargo clippy 2>&1",
            "cargo nextest run",
            "cargo nextest list",
            "strict-check fast",
            "git status",
            "git diff",
            "echo ok",
        ] {
            assert!(evaluate_shell_command(Role::Builder, ok_cmd).is_ok(), "{ok_cmd}");
        }
        for bad_builder in [
            "git push origin main",
            "cargo publish",
            "git -C . push",
            "git diff --output=crates/a/Cargo.toml",
            "cargo check\nrm -rf spec",
            "sh -c 'echo x'",
            "bash -c 'echo x'",
            "python3 -Ic \"open('x','w')\"",
            "perl -e 'print 1'",
            "rm -rf spec",
            "dd if=/dev/zero of=spec/a",
            "ln -s /tmp/a spec/a",
            "cargo check # tests",
            "cargo\\ check",
            "ls .cargo",
            "cat .clippy.toml",
            "echo x > crates/app-core/src/lib.rs",
            "echo x >> crates/app-core/src/lib.rs",
            "sed -i 's/a/b/' crates/app-core/src/lib.rs",
            "cargo check | tee out.txt",
            "pwsh -Command Set-Content x y",
        ] {
            assert!(evaluate_shell_command(Role::Builder, bad_builder).is_err(), "{bad_builder}");
        }
        assert!(evaluate_shell_command(Role::Verifier, "echo '// ok' > crates/app-core/tests/behaviour.rs").is_ok());
        assert!(evaluate_shell_command(Role::Verifier, "echo '// bad' > crates/app-core/src/lib.rs").is_err());
        assert!(evaluate_shell_command(Role::Reviewer, "echo '{}' > review/001.json").is_ok());
        assert!(evaluate_shell_command(Role::Reviewer, "echo '{}' > review/spec-001.json").is_err());
        assert!(evaluate_shell_command(Role::SpecAuthor, "strict-check fast").is_ok());
        assert!(evaluate_shell_command(Role::SpecAuthor, "git diff --output=review/spec-001.json").is_err());
        assert!(evaluate_shell_command(Role::SpecReviewer, "strict-check fast").is_ok());
        assert!(evaluate_shell_command(Role::SpecReviewer, "echo '{}' > review/spec-001.json").is_err());
    }
}
