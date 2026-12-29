use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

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

pub(crate) fn collect_touched_paths(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
) -> Result<BTreeSet<String>, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let prefix = resolve_repo_prefix(root, env)?;
    let mut raw_paths = BTreeSet::new();

    let stdout_head = run_git_stdout_result(
        root,
        env,
        &["diff", "--no-ext-diff", "--no-color", "--name-status", "-z", &merge_base, "HEAD"],
    )?;
    parse_name_status_z(&stdout_head, &mut raw_paths);

    let stdout_work = run_git_stdout_result(
        root,
        env,
        &["diff", "--no-ext-diff", "--no-color", "--name-status", "-z", &merge_base],
    )?;
    parse_name_status_z(&stdout_work, &mut raw_paths);

    let stdout_status = run_git_stdout_result(
        root,
        env,
        &["status", "--porcelain", "-z", "--untracked-files=all"],
    )?;
    parse_porcelain_z(&stdout_status, &mut raw_paths);

    let stdout_ignored = run_git_stdout_result(
        root,
        env,
        &["status", "--porcelain", "-z", "--ignored=matching"],
    )?;
    parse_porcelain_z(&stdout_ignored, &mut raw_paths);

    let mut paths = BTreeSet::new();
    for raw in raw_paths {
        let Some(rel) = strip_repo_prefix(&raw, &prefix) else {
            continue;
        };
        if is_ignored_noise_path(&rel) {
            continue;
        }
        if rel.ends_with('/') {
            expand_ignored_dir(root, &rel, &mut paths);
        } else {
            paths.insert(rel);
        }
    }
    Ok(paths)
}

fn expand_ignored_dir(root: &Path, rel_dir: &str, out: &mut BTreeSet<String>) {
    let dir_path = root.join(rel_dir.trim_end_matches('/'));
    if !dir_path.is_dir() {
        out.insert(rel_dir.to_owned());
        return;
    }
    let walker = walkdir::WalkDir::new(&dir_path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !crate::config::is_pruned_build_dir(root, entry.path()));
    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() && !entry.file_type().is_symlink() {
            continue;
        }
        if let Some(rel) = crate::config::normalize_rel_path(root, entry.path())
            && !is_ignored_noise_path(&rel)
        {
            out.insert(rel);
        }
    }
}

pub(crate) fn list_files_at_base(
    root: &Path,
    base: &str,
    env: &ScrubbedEnv,
) -> Result<Vec<String>, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let prefix = resolve_repo_prefix(root, env)?;
    let stdout = run_git_stdout_result(
        root,
        env,
        &["ls-tree", "-r", "--full-tree", "-z", "--name-only", &merge_base],
    )?;
    let mut out = Vec::new();
    for raw in stdout.split('\0').filter(|entry| !entry.is_empty()) {
        if let Some(rel) = strip_repo_prefix(raw, &prefix) {
            out.push(rel);
        }
    }
    Ok(out)
}

pub(crate) fn read_file_at_base(
    root: &Path,
    base: &str,
    rel_path: &str,
    env: &ScrubbedEnv,
) -> Result<Option<String>, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let prefix = resolve_repo_prefix(root, env)?;
    let cleaned = rel_path.replace('\\', "/");
    if cleaned.trim().is_empty() || cleaned.starts_with('/') || cleaned.contains("..") {
        return Err(format!("invalid relative path `{rel_path}`"));
    }
    let repo_rel = format!("{prefix}{cleaned}");
    let ls_stdout = run_git_stdout_result(
        root,
        env,
        &["ls-tree", "-z", "--name-only", &merge_base, "--", &repo_rel],
    )?;
    if ls_stdout.trim_matches('\0').is_empty() {
        return Ok(None);
    }
    let spec = format!("{merge_base}:{repo_rel}");
    let content = run_git_stdout_result(root, env, &["show", &spec])?;
    Ok(Some(content))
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

fn resolve_repo_prefix(root: &Path, env: &ScrubbedEnv) -> Result<String, String> {
    let stdout = run_git_stdout_result(root, env, &["rev-parse", "--show-prefix"])?;
    let cleaned = stdout.trim_end_matches(['\r', '\n']).replace('\\', "/");
    if cleaned.is_empty() || cleaned.ends_with('/') {
        Ok(cleaned)
    } else {
        Ok(format!("{cleaned}/"))
    }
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

fn strip_repo_prefix(raw: &str, prefix: &str) -> Option<String> {
    let cleaned = raw.replace('\\', "/");
    if prefix.is_empty() {
        return Some(cleaned);
    }
    cleaned.strip_prefix(prefix).map(str::to_owned)
}

fn is_ignored_noise_path(rel: &str) -> bool {
    rel == "target"
        || rel.starts_with("target/")
        || rel == ".git"
        || rel.starts_with(".git/")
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
            "?? crates/a/tests/rogue.rs\0R  new.rs\0old.rs\0!! .config/nextest.toml\0",
            &mut porcelain_out,
        );
        assert!(porcelain_out.contains("crates/a/tests/rogue.rs"));
        assert!(porcelain_out.contains("old.rs"));
        assert!(porcelain_out.contains("new.rs"));
        assert!(porcelain_out.contains(".config/nextest.toml"));
    }

    #[test]
    fn strip_repo_prefix_scopes_to_workspace_subdir() {
        assert_eq!(
            strip_repo_prefix("sub/app/Cargo.toml", "sub/app/"),
            Some(String::from("Cargo.toml"))
        );
        assert_eq!(strip_repo_prefix("other/Cargo.toml", "sub/app/"), None);
        assert_eq!(
            strip_repo_prefix("Cargo.toml", ""),
            Some(String::from("Cargo.toml"))
        );
        assert!(is_ignored_noise_path("target/debug/foo"));
        assert!(is_ignored_noise_path(".git/config"));
        assert!(!is_ignored_noise_path(".config/nextest.toml"));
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
    }
}
