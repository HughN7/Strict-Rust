use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::config::normalize_line_endings;
use crate::env_scrub::ScrubbedEnv;

pub(crate) fn resolve_short_sha(root: &Path, base: &str, env: &ScrubbedEnv) -> String {
    if !base.trim().is_empty()
        && !base.starts_with('-')
        && let Ok(sha) = run_git_stdout_result(root, env, &["rev-parse", "--short", base])
    {
        let trimmed = sha.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    base.to_owned()
}

pub(crate) fn is_lock_changed_vs_base(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
) -> Result<bool, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    is_file_changed_vs_rev(root, &merge_base, "strict-rust.lock", env)
}

pub(crate) fn collect_touched_paths(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
) -> Result<BTreeSet<String>, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let mut paths = BTreeSet::new();

    let stdout_head = run_git_stdout_result(
        root,
        env,
        &["diff", "--no-ext-diff", "--no-color", "--name-status", "-z", &merge_base, "HEAD"],
    )?;
    parse_name_status_z(&stdout_head, &mut paths);

    let stdout_work = run_git_stdout_result(
        root,
        env,
        &["diff", "--no-ext-diff", "--no-color", "--name-status", "-z", &merge_base],
    )?;
    parse_name_status_z(&stdout_work, &mut paths);

    let stdout_status = run_git_stdout_result(
        root,
        env,
        &["status", "--porcelain", "-z", "--untracked-files=all"],
    )?;
    parse_porcelain_z(&stdout_status, &mut paths);

    Ok(paths)
}

pub(crate) fn resolve_merge_base(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
) -> Result<String, String> {
    if base.trim().is_empty() || base.starts_with('-') {
        return Err(format!("invalid base revision `{base}`"));
    }
    let stdout = run_git_stdout_result(root, env, &["merge-base", base, "HEAD"])?;
    let sha = stdout.trim().to_owned();
    if sha.is_empty() {
        return Err(format!("git merge-base `{base}` HEAD returned empty output"));
    }
    Ok(sha)
}

pub(crate) fn is_file_changed_vs_rev(
    root: &Path,
    rev: &str,
    rel_path: &str,
    env: &ScrubbedEnv,
) -> Result<bool, String> {
    if rev.trim().is_empty() || rev.starts_with('-') {
        return Err(format!("invalid git revision `{rev}`"));
    }
    if rel_path.trim().is_empty() {
        return Err(String::from("empty relative path"));
    }
    let commit_ref = format!("{rev}^{{commit}}");
    let _ = run_git_stdout_result(root, env, &["rev-parse", "--verify", &commit_ref])?;

    let spec = format!("{rev}:{rel_path}");
    let show_output = run_git_output(root, env, &["show", &spec])?;
    if show_output.status.success() {
        let Ok(disk_bytes) = fs::read(root.join(rel_path)) else {
            return Ok(true);
        };
        return Ok(normalize_line_endings(&show_output.stdout) != normalize_line_endings(&disk_bytes));
    }

    let ls_stdout = run_git_stdout_result(root, env, &["ls-tree", "-z", "--name-only", rev, "--", rel_path])?;
    if ls_stdout.is_empty() {
        return Ok(root.join(rel_path).exists());
    }
    let stderr = String::from_utf8_lossy(&show_output.stderr);
    Err(format!("git show `{spec}` failed: {}", stderr.trim()))
}

pub(crate) fn run_git_stdout_result(
    root: &Path,
    env: &ScrubbedEnv,
    args: &[&str],
) -> Result<String, String> {
    let output = run_git_output(root, env, args)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let msg = if stderr.trim().is_empty() {
            stdout.trim().to_owned()
        } else {
            stderr.trim().to_owned()
        };
        return Err(format!("git {:?} failed: {msg}", args));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn run_git_output(
    root: &Path,
    env: &ScrubbedEnv,
    args: &[&str],
) -> Result<std::process::Output, String> {
    let mut cmd = Command::new("git");
    cmd.current_dir(root)
        .args([
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.external=",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "color.ui=false",
        ])
        .args(args);
    env.apply_to_command(&mut cmd);
    cmd.output()
        .map_err(|err| format!("failed to invoke git {:?}: {err}", args))
}

fn parse_name_status_z(stdout: &str, out: &mut BTreeSet<String>) {
    let mut fields = stdout.split('\0');
    while let Some(status) = fields.next() {
        if status.is_empty() {
            continue;
        }
        let is_rename_or_copy = status.starts_with('R') || status.starts_with('C');
        insert_non_empty_path(fields.next(), out);
        if is_rename_or_copy {
            insert_non_empty_path(fields.next(), out);
        }
    }
}

fn parse_porcelain_z(stdout: &str, out: &mut BTreeSet<String>) {
    let mut entries = stdout.split('\0');
    while let Some(entry) = entries.next() {
        let Some(status) = entry.get(..2) else {
            continue;
        };
        insert_non_empty_path(entry.get(3..), out);
        if status.contains('R') || status.contains('C') {
            insert_non_empty_path(entries.next(), out);
        }
    }
}

fn insert_non_empty_path(raw: Option<&str>, out: &mut BTreeSet<String>) {
    let Some(text) = raw else {
        return;
    };
    let cleaned = text.replace('\\', "/");
    if !cleaned.is_empty() {
        out.insert(cleaned);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_git_name_status_and_porcelain_renames() {
        let mut out = BTreeSet::new();
        parse_name_status_z(
            "M\0crates/a/src/lib.rs\0R100\0crates/a/tests/old.rs\0crates/a/tests/new.rs\0",
            &mut out,
        );
        assert!(out.contains("crates/a/src/lib.rs"));
        assert!(out.contains("crates/a/tests/old.rs"));
        assert!(out.contains("crates/a/tests/new.rs"));

        let mut porcelain_out = BTreeSet::new();
        parse_porcelain_z(
            "?? crates/a/tests/rogue.rs\0R  new.rs\0old.rs\0?? arrow -> file.rs\0",
            &mut porcelain_out,
        );
        assert!(porcelain_out.contains("crates/a/tests/rogue.rs"));
        assert!(porcelain_out.contains("old.rs"));
        assert!(porcelain_out.contains("new.rs"));
        assert!(porcelain_out.contains("arrow -> file.rs"));
    }

    #[test]
    fn resolve_merge_base_rejects_bad_ref() {
        let tmp = TempDir::new().ok();
        let Some(tmp_dir) = tmp else {
            return;
        };
        let env = crate::env_scrub::scrub_current_env(None);
        assert!(resolve_merge_base(tmp_dir.path(), "nonexistent-ref", &env).is_err());
        assert!(resolve_merge_base(tmp_dir.path(), "--evil-flag", &env).is_err());
        assert!(is_lock_changed_vs_base(tmp_dir.path(), "HEAD", &env).is_err());
    }
}
