use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use globset::GlobSet;
use walkdir::WalkDir;

use crate::config::{discover_workspace_members, normalize_rel_path};
use crate::env_scrub::ScrubbedEnv;
use crate::verify_diff::build_protected_globset;
use crate::verify_git::{resolve_merge_base, run_git_stdout_result};

struct UntrackedScanCtx<'a> {
    root: &'a Path,
    tracked: &'a BTreeSet<String>,
    test_excludes: &'a GlobSet,
    out: &'a mut BTreeSet<String>,
}

pub(crate) fn collect_src_diff(root: &Path, base: &str, env: &ScrubbedEnv) -> Result<String, String> {
    let merge_base = resolve_merge_base(root, base, env)?;
    let mut combined = run_git_src_diff(root, env, &merge_base)?;
    let untracked = collect_untracked_src_diffs(root, env)?;
    if !untracked.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&untracked);
    }
    Ok(combined)
}

pub(crate) fn diff_has_code_lines(diff: &str) -> bool {
    diff.lines().any(|line| {
        let content = if let Some(added) = line.strip_prefix('+')
            && !added.starts_with("++")
        {
            added
        } else if let Some(removed) = line.strip_prefix('-')
            && !removed.starts_with("--")
        {
            removed
        } else {
            return false;
        };
        let trimmed = content.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed == "*" || trimmed.starts_with("* ") {
            return false;
        }
        if trimmed.starts_with("/*") {
            return trimmed
                .split_once("*/")
                .is_some_and(|(_, rest)| !rest.trim().is_empty());
        }
        true
    })
}

fn run_git_src_diff(root: &Path, env: &ScrubbedEnv, rev: &str) -> Result<String, String> {
    let pathspecs = build_member_src_pathspecs(root);
    let mut args = vec![
        String::from("diff"),
        String::from("--relative"),
        String::from("--no-ext-diff"),
        String::from("--no-color"),
        rev.to_owned(),
        String::from("--"),
    ];
    args.extend(pathspecs);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_git_stdout_result(root, env, &arg_refs)
}

fn build_member_src_pathspecs(root: &Path) -> Vec<String> {
    let mut specs = Vec::new();
    let members = discover_workspace_members(root).unwrap_or_else(|_| vec![root.to_path_buf()]);
    for member in members {
        let rel = if member == root {
            String::new()
        } else if let Some(normalized) = normalize_rel_path(root, &member) {
            normalized
        } else {
            continue;
        };
        if rel.is_empty() {
            specs.push(String::from("*.rs"));
            specs.push(String::from("**/*.rs"));
            specs.push(String::from(":!tests.rs"));
            specs.push(String::from(":!tests/**"));
            specs.push(String::from(":!**/tests.rs"));
            specs.push(String::from(":!**/tests/**"));
            specs.push(String::from(":!benches/**"));
            specs.push(String::from(":!examples/**"));
            specs.push(String::from(":!build.rs"));
        } else {
            specs.push(format!("{rel}/*.rs"));
            specs.push(format!("{rel}/**/*.rs"));
            specs.push(format!(":!{rel}/tests.rs"));
            specs.push(format!(":!{rel}/tests/**"));
            specs.push(format!(":!{rel}/**/tests.rs"));
            specs.push(format!(":!{rel}/**/tests/**"));
            specs.push(format!(":!{rel}/benches/**"));
            specs.push(format!(":!{rel}/examples/**"));
            specs.push(format!(":!{rel}/build.rs"));
        }
    }
    if specs.is_empty() {
        specs.push(String::from("crates/*/src/**"));
        specs.push(String::from(":!crates/*/src/**/tests.rs"));
        specs.push(String::from(":!crates/*/src/**/tests/**"));
    }
    specs
}

fn collect_untracked_src_diffs(root: &Path, env: &ScrubbedEnv) -> Result<String, String> {
    let tracked_stdout = run_git_stdout_result(root, env, &["ls-files", "--cached", "-z"])?;
    let tracked: BTreeSet<String> = tracked_stdout
        .split('\0')
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.replace('\\', "/"))
        .collect();
    let test_excludes = build_protected_globset(&[
        String::from("**/tests.rs"),
        String::from("**/tests/**"),
        String::from("tests.rs"),
        String::from("tests/**"),
        String::from("benches/**"),
        String::from("examples/**"),
        String::from("build.rs"),
    ])
    .map_err(|err| format!("failed to build test exclude globs: {err}"))?;
    let members = discover_workspace_members(root)
        .map_err(|err| format!("failed to discover workspace members: {err}"))?;

    let mut rel_paths = BTreeSet::new();
    let mut scan_ctx = UntrackedScanCtx {
        root,
        tracked: &tracked,
        test_excludes: &test_excludes,
        out: &mut rel_paths,
    };
    for member in members {
        if member.is_dir() {
            collect_untracked_rs_in_dir(&member, &member, &mut scan_ctx);
        }
    }

    let mut out = String::new();
    for rel_path in rel_paths {
        if let Some(patch) = synthesize_new_file_diff(root, &rel_path)? {
            out.push_str(&patch);
        }
    }
    Ok(out)
}

fn collect_untracked_rs_in_dir(member_dir: &Path, src_dir: &Path, ctx: &mut UntrackedScanCtx<'_>) {
    let walker = WalkDir::new(src_dir)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !crate::config::is_pruned_build_dir(ctx.root, entry.path()));
    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path().extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let Some(rel) = normalize_rel_path(ctx.root, entry.path()) else {
            continue;
        };
        let member_rel = normalize_rel_path(member_dir, entry.path()).unwrap_or_else(|| rel.clone());
        if !ctx.tracked.contains(&rel) && !ctx.test_excludes.is_match(&member_rel) {
            ctx.out.insert(rel);
        }
    }
}

fn synthesize_new_file_diff(root: &Path, rel_path: &str) -> Result<Option<String>, String> {
    let bytes = fs::read(root.join(rel_path))
        .map_err(|err| format!("failed to read untracked src file `{rel_path}`: {err}"))?;
    let normalized = normalize_line_endings(&bytes);
    let text = String::from_utf8_lossy(&normalized);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Ok(None);
    }
    let mut patch = format!(
        "diff --git a/{rel_path} b/{rel_path}\n\
         new file mode 100644\n\
         --- /dev/null\n\
         +++ b/{rel_path}\n\
         @@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for line in lines {
        patch.push('+');
        patch.push_str(line);
        patch.push('\n');
    }
    Ok(Some(patch))
}

fn normalize_line_endings(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut iter = bytes.iter().copied().peekable();
    while let Some(byte) = iter.next() {
        if byte == b'\r' && iter.peek() == Some(&b'\n') {
            continue;
        }
        out.push(byte);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as StdCommand;

    #[test]
    fn diff_has_code_lines_detects_pure_deletion() {
        let diff = "--- a/crates/app/src/lib.rs\n+++ b/crates/app/src/lib.rs\n@@ -1,1 +0,0 @@\n-pub fn gone() -> u32 { 1 }\n";
        assert!(diff_has_code_lines(diff));
        let comments_only = "--- a/x.rs\n+++ b/x.rs\n@@ -1,1 +0,0 @@\n-// just a comment\n";
        assert!(!diff_has_code_lines(comments_only));
    }

    #[test]
    fn collect_src_diff_ignores_src_gitignore_for_untracked_rs() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        assert!(fs::create_dir_all(root.join("crates/app/src")).is_ok());
        assert!(fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = [\"crates/*\"]\n").is_ok());
        assert!(fs::write(root.join("crates/app/Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").is_ok());
        assert!(fs::write(root.join("crates/app/src/lib.rs"), "pub fn base() {}\n").is_ok());
        assert!(StdCommand::new("git").current_dir(root).args(["init"]).status().is_ok_and(|st| st.success()));
        assert!(StdCommand::new("git").current_dir(root).args(["config", "user.name", "T"]).status().is_ok_and(|st| st.success()));
        assert!(StdCommand::new("git").current_dir(root).args(["config", "user.email", "t@example.invalid"]).status().is_ok_and(|st| st.success()));
        assert!(StdCommand::new("git").current_dir(root).args(["add", "."]).status().is_ok_and(|st| st.success()));
        assert!(StdCommand::new("git").current_dir(root).args(["commit", "-m", "init"]).status().is_ok_and(|st| st.success()));

        assert!(fs::write(root.join("crates/app/src/.gitignore"), "*.rs\n").is_ok());
        assert!(fs::write(root.join("crates/app/src/sneaky.rs"), "pub fn hidden() -> u32 { 7 }\n").is_ok());

        let env = crate::env_scrub::scrub_current_env(None);
        let diff = collect_src_diff(root, "HEAD", &env);
        assert!(diff.as_ref().is_ok_and(|text| text.contains("sneaky.rs") && text.contains("pub fn hidden()")));
    }
}
