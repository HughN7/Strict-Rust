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

    let stdout_head = run_git_stdout_result(root, env, &["diff", "--name-status", &merge_base, "HEAD"])?;
    parse_name_status(&stdout_head, &mut paths);

    let stdout_work = run_git_stdout_result(root, env, &["diff", "--name-status", &merge_base])?;
    parse_name_status(&stdout_work, &mut paths);

    let stdout_status =
        run_git_stdout_result(root, env, &["status", "--porcelain", "--untracked-files=all"])?;
    parse_porcelain(&stdout_status, &mut paths);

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
        .args(["-c", "core.quotePath=false"])
        .args(args);
    env.apply_to_command(&mut cmd);
    cmd.output()
        .map_err(|err| format!("failed to invoke git {:?}: {err}", args))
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

pub(crate) fn clean_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
    {
        let decoded = decode_c_escaped_bytes(inner);
        return String::from_utf8_lossy(&decoded).replace('\\', "/");
    }
    trimmed.replace('\\', "/")
}

fn decode_c_escaped_bytes(inner: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(inner.len());
    let mut iter = inner.as_bytes().iter().copied().peekable();
    while let Some(byte) = iter.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let Some(escaped) = iter.next() else {
            out.push(b'\\');
            break;
        };
        if let Some(mapped) = decode_simple_escape(escaped) {
            out.push(mapped);
        } else if (b'0'..=b'7').contains(&escaped) {
            out.push(decode_octal_escape(escaped, &mut iter));
        } else {
            out.push(escaped);
        }
    }
    out
}

fn decode_simple_escape(byte: u8) -> Option<u8> {
    match byte {
        b'\\' => Some(b'\\'),
        b'"' => Some(b'"'),
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b't' => Some(b'\t'),
        b'n' => Some(b'\n'),
        b'v' => Some(0x0b),
        b'f' => Some(0x0c),
        b'r' => Some(b'\r'),
        _ => None,
    }
}

fn decode_octal_escape(
    first: u8,
    iter: &mut std::iter::Peekable<std::iter::Copied<std::slice::Iter<'_, u8>>>,
) -> u8 {
    let mut val = first.saturating_sub(b'0');
    for _ in 0..2 {
        if let Some(next_digit @ b'0'..=b'7') = iter.peek().copied() {
            let _ = iter.next();
            val = val
                .saturating_mul(8)
                .saturating_add(next_digit.saturating_sub(b'0'));
        } else {
            break;
        }
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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

    #[test]
    fn decodes_c_escaped_octal_and_quoted_git_paths() {
        assert_eq!(
            clean_git_path("\"crates/a/tests/caf\\303\\251.rs\""),
            "crates/a/tests/café.rs"
        );
        assert_eq!(
            clean_git_path("\"crates/a/tests/q\\\"uote.rs\""),
            "crates/a/tests/q\"uote.rs"
        );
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
