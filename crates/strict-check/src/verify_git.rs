use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::config::normalize_line_endings;
use crate::env_scrub::ScrubbedEnv;

pub(crate) fn resolve_short_sha(root: &Path, base: &str, env: &ScrubbedEnv) -> String {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(["rev-parse", "--short", base]);
    env.apply_to_command(&mut cmd);
    if let Ok(output) = cmd.output()
        && output.status.success()
    {
        let sha = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !sha.is_empty() {
            return sha;
        }
    }
    base.to_owned()
}

pub(crate) fn is_lock_changed_vs_base(root: &Path, base: &str, env: &ScrubbedEnv) -> bool {
    let spec = format!("{base}:strict-rust.lock");
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(["show", &spec]);
    env.apply_to_command(&mut cmd);

    let Ok(output) = cmd.output() else {
        return true;
    };
    if !output.status.success() {
        return true;
    }

    let Ok(disk_bytes) = fs::read(root.join("strict-rust.lock")) else {
        return true;
    };

    normalize_line_endings(&output.stdout) != normalize_line_endings(&disk_bytes)
}

pub(crate) fn collect_touched_paths(root: &Path, base: &str, env: &ScrubbedEnv) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();

    let range = format!("{base}...HEAD");
    if let Some(stdout) = run_git_stdout(root, env, &["diff", "--name-status", &range]) {
        parse_name_status(&stdout, &mut paths);
    }

    if let Some(stdout) = run_git_stdout(root, env, &["diff", "--name-status", base]) {
        parse_name_status(&stdout, &mut paths);
    }

    if let Some(stdout) =
        run_git_stdout(root, env, &["status", "--porcelain", "--untracked-files=all"])
    {
        parse_porcelain(&stdout, &mut paths);
    }

    paths
}

fn run_git_stdout(root: &Path, env: &ScrubbedEnv, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root).args(args);
    env.apply_to_command(&mut cmd);
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_name_status(stdout: &str, out: &mut BTreeSet<String>) {
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let Some(_status) = parts.next() else {
            continue;
        };
        let cleaned_paths = parts
            .map(clean_git_path)
            .filter(|cleaned| !cleaned.is_empty());
        out.extend(cleaned_paths);
    }
}

fn parse_porcelain(stdout: &str, out: &mut BTreeSet<String>) {
    for line in stdout.lines() {
        let Some(rest) = line.get(3..) else {
            continue;
        };
        let (first, second) = rest
            .split_once(" -> ")
            .map_or((rest, None), |(old_path, new_path)| (old_path, Some(new_path)));
        let cleaned_paths = [Some(first), second]
            .into_iter()
            .flatten()
            .map(clean_git_path)
            .filter(|cleaned| !cleaned.is_empty());
        out.extend(cleaned_paths);
    }
}

fn clean_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(trimmed);
    unquoted.replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_name_status_and_porcelain_renames() {
        let mut out = BTreeSet::new();
        parse_name_status(
            "M\tcrates/a/src/lib.rs\nR100\tcrates/a/tests/old.rs\tcrates/a/tests/new.rs\n",
            &mut out,
        );
        assert!(out.contains("crates/a/src/lib.rs"));
        assert!(out.contains("crates/a/tests/old.rs"));
        assert!(out.contains("crates/a/tests/new.rs"));

        let mut porcelain_out = BTreeSet::new();
        parse_porcelain(
            "?? crates/a/tests/rogue.rs\nR  old.rs -> new.rs\n",
            &mut porcelain_out,
        );
        assert!(porcelain_out.contains("crates/a/tests/rogue.rs"));
        assert!(porcelain_out.contains("old.rs"));
        assert!(porcelain_out.contains("new.rs"));
    }
}
