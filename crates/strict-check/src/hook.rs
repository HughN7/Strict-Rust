use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde_json::{Value, json};

use crate::RunOutput;
use crate::cli::{AgentTool, Role};
use crate::config::{StrictRustConfig, load_config};

const VERIFIER_WRITABLE: &[&str] = &[
    "crates/*/tests/**",
    "crates/*/src/**/tests.rs",
    "spec/**",
    "proptest-regressions/**",
];

const VERIFIER_DENIED: &[&str] = &[
    "strict-rust.*",
    "review/**",
    "Cargo.toml",
    "Cargo.lock",
    "crates/*/Cargo.toml",
    "crates/*/build.rs",
    "clippy.toml",
    ".clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    ".cargo/**",
    ".config/**",
    ".github/**",
    ".claude/**",
    ".codex/**",
    ".agents/**",
    "AGENTS.md",
    "CLAUDE.md",
];

const REVIEWER_WRITABLE: &[&str] = &["review/**", ".cargo/mutants.toml"];

const REVIEWER_DENIED: &[&str] = &[
    "strict-rust.*",
    "crates/**",
    "spec/**",
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    ".clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    ".github/**",
    ".claude/**",
    ".codex/**",
    ".agents/**",
    "AGENTS.md",
    "CLAUDE.md",
];

const ALWAYS_DENIED: &[&str] = &[".git/**", "strict-rust.lock"];

const CODEX_BASH_FORBIDDEN_SUBSTRINGS: &[&str] = &[
    "git push",
    "cargo publish",
    "strict-rust.",
    "tests.rs",
    "/tests/",
    "\\tests\\",
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "review/",
    "review\\",
    "spec/",
    "spec\\",
    ".git",
    ".codex",
    ".claude",
    ".agents",
    "AGENTS.md",
    "CLAUDE.md",
];

#[must_use]
pub fn run_hook(root: &Path, role: Role, tool: AgentTool, record_dir: Option<&Path>) -> RunOutput {
    let mut payload = Vec::new();
    if let Err(err) = io::stdin().read_to_end(&mut payload) {
        return deny_output(
            tool,
            role,
            &format!("failed to read hook payload from stdin: {err}"),
        );
    }

    if let Some(dir) = record_dir {
        let record_msg = record_payload(dir, tool, &payload);
        return deny_output(tool, role, &record_msg);
    }

    match tool {
        AgentTool::Claude => evaluate_claude_hook(root, role, &payload),
        AgentTool::Codex => evaluate_codex_hook(root, role, &payload),
        AgentTool::Antigravity => evaluate_antigravity_hook(root, role, &payload),
    }
}

fn record_payload(dir: &Path, tool: AgentTool, payload: &[u8]) -> String {
    let tool_name = match tool {
        AgentTool::Claude => "claude",
        AgentTool::Codex => "codex",
        AgentTool::Antigravity => "antigravity",
    };
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    if let Err(err) = fs::create_dir_all(dir) {
        return format!(
            "failed to create record dir `{}`: {err}; denied write",
            dir.display()
        );
    }
    let out_path = dir.join(format!("{tool_name}-{epoch_ms}.json"));
    match fs::write(&out_path, payload) {
        Ok(()) => format!("recorded payload to `{}` and denied write", out_path.display()),
        Err(err) => format!("failed to write recorded payload: {err}; denied write"),
    }
}

fn allow_output(tool: AgentTool) -> RunOutput {
    match tool {
        AgentTool::Claude => RunOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        },
        AgentTool::Codex => RunOutput {
            stdout: String::from("{\"permissionDecision\":\"allow\"}\n"),
            stderr: String::new(),
            exit_code: 0,
        },
        AgentTool::Antigravity => RunOutput {
            stdout: String::from("{\"decision\":\"allow\"}\n"),
            stderr: String::new(),
            exit_code: 0,
        },
    }
}

fn deny_output(tool: AgentTool, role: Role, reason: &str) -> RunOutput {
    let role_name = role_label(role);
    match tool {
        AgentTool::Claude => RunOutput {
            stdout: String::new(),
            stderr: format!("strict-check blocked write ({role_name}): {reason}\n"),
            exit_code: 2,
        },
        AgentTool::Codex => {
            let body = serde_json::to_string(&json!({
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }))
            .unwrap_or_else(|_| String::from("{\"permissionDecision\":\"deny\"}"));
            RunOutput {
                stdout: format!("{body}\n"),
                stderr: format!("strict-check blocked ({role_name}): {reason}\n"),
                exit_code: 2,
            }
        }
        AgentTool::Antigravity => {
            // Antigravity treats crashes/non-zero exits as allow, so always exit 0 with explicit deny JSON.
            let body = serde_json::to_string(&json!({
                "decision": "deny",
                "reason": reason,
            }))
            .unwrap_or_else(|_| String::from("{\"decision\":\"deny\"}"));
            RunOutput {
                stdout: format!("{body}\n"),
                stderr: String::new(),
                exit_code: 0,
            }
        }
    }
}

const fn role_label(role: Role) -> &'static str {
    match role {
        Role::Builder => "builder",
        Role::Verifier => "verifier",
        Role::Reviewer => "reviewer",
    }
}

#[must_use]
pub fn evaluate_claude_hook(root: &Path, role: Role, payload: &[u8]) -> RunOutput {
    let config = match load_config(root) {
        Ok(c) => c,
        Err(err) => return deny_output(AgentTool::Claude, role, &format!("{err}")),
    };

    let paths = match parse_claude_paths(payload) {
        Ok(p) => p,
        Err(reason) => return deny_output(AgentTool::Claude, role, &reason),
    };

    for raw_path in &paths {
        if let Err(reason) = evaluate_path_for_role(root, &config, role, raw_path) {
            return deny_output(AgentTool::Claude, role, &reason);
        }
    }

    allow_output(AgentTool::Claude)
}

#[must_use]
pub fn evaluate_codex_hook(root: &Path, role: Role, payload: &[u8]) -> RunOutput {
    let config = match load_config(root) {
        Ok(c) => c,
        Err(err) => return deny_output(AgentTool::Codex, role, &format!("{err}")),
    };

    match parse_codex_action(payload) {
        Ok(CodexAction::Paths(paths)) => {
            for raw_path in &paths {
                if let Err(reason) = evaluate_path_for_role(root, &config, role, raw_path) {
                    return deny_output(AgentTool::Codex, role, &reason);
                }
            }
            allow_output(AgentTool::Codex)
        }
        Ok(CodexAction::Bash(command)) => {
            if let Err(reason) = evaluate_codex_bash(&command) {
                return deny_output(AgentTool::Codex, role, &reason);
            }
            allow_output(AgentTool::Codex)
        }
        Err(reason) => deny_output(AgentTool::Codex, role, &reason),
    }
}

#[must_use]
pub fn resolve_project_root(
    fallback_cwd: &Path,
    payload_obj: Option<&serde_json::Map<String, Value>>,
) -> PathBuf {
    if let Some(obj) = payload_obj {
        if let Some(cwd_str) = obj.get("cwd").and_then(Value::as_str)
            && !cwd_str.is_empty()
            && let Some(found) = find_strict_rust_root(Path::new(cwd_str))
        {
            return found;
        }
        if let Some(workspaces) = obj.get("workspacePaths").and_then(Value::as_array) {
            for ws in workspaces {
                if let Some(ws_str) = ws.as_str()
                    && !ws_str.is_empty()
                    && let Some(found) = find_strict_rust_root(Path::new(ws_str))
                {
                    return found;
                }
            }
        }
    }
    find_strict_rust_root(fallback_cwd).unwrap_or_else(|| fallback_cwd.to_path_buf())
}

fn find_strict_rust_root(start: &Path) -> Option<PathBuf> {
    for ancestor in start.ancestors() {
        if ancestor.join("strict-rust.toml").is_file() {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

#[must_use]
pub fn evaluate_antigravity_hook(root: &Path, role: Role, payload: &[u8]) -> RunOutput {
    if payload.is_empty() {
        return deny_output(AgentTool::Antigravity, role, "empty hook payload");
    }
    let value: Value = match serde_json::from_slice(payload) {
        Ok(v) => v,
        Err(err) => {
            return deny_output(
                AgentTool::Antigravity,
                role,
                &format!("malformed hook JSON: {err}"),
            );
        }
    };
    let Some(obj) = value.as_object() else {
        return deny_output(
            AgentTool::Antigravity,
            role,
            "hook payload must be a JSON object",
        );
    };

    let project_root = resolve_project_root(root, Some(obj));
    let config = match load_config(&project_root) {
        Ok(c) => c,
        Err(err) => return deny_output(AgentTool::Antigravity, role, &format!("{err}")),
    };

    match parse_antigravity_action_from_obj(obj) {
        Ok(CodexAction::Paths(paths)) => {
            for raw_path in &paths {
                if let Err(reason) = evaluate_path_for_role(&project_root, &config, role, raw_path)
                {
                    return deny_output(AgentTool::Antigravity, role, &reason);
                }
            }
            allow_output(AgentTool::Antigravity)
        }
        Ok(CodexAction::Bash(command)) => {
            if let Err(reason) = evaluate_codex_bash(&command) {
                return deny_output(AgentTool::Antigravity, role, &reason);
            }
            allow_output(AgentTool::Antigravity)
        }
        Err(reason) => deny_output(AgentTool::Antigravity, role, &reason),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CodexAction {
    Paths(Vec<String>),
    Bash(String),
}

pub fn parse_codex_action(payload: &[u8]) -> Result<CodexAction, String> {
    if payload.is_empty() {
        return Err(String::from("empty hook payload"));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| format!("malformed hook JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err(String::from("hook payload must be a JSON object"));
    };
    let Some(tool_name) = obj.get("tool_name").and_then(Value::as_str) else {
        return Err(String::from("missing string field `tool_name`"));
    };

    match tool_name {
        "apply_patch" => {
            let patch_text = obj
                .get("tool_input")
                .and_then(Value::as_object)
                .and_then(|ti| {
                    ti.get("patch")
                        .or_else(|| ti.get("input"))
                        .and_then(Value::as_str)
                })
                .or_else(|| obj.get("tool_input").and_then(Value::as_str))
                .or_else(|| obj.get("input").and_then(Value::as_str))
                .ok_or_else(|| String::from("missing patch text for apply_patch"))?;
            let paths = parse_apply_patch_paths(patch_text)?;
            Ok(CodexAction::Paths(paths))
        }
        "Edit" | "Write" => {
            let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
                return Err(String::from("missing object field `tool_input`"));
            };
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("missing file_path/path in tool_input"))?;
            Ok(CodexAction::Paths(vec![path.to_owned()]))
        }
        "Bash" => {
            let command = obj
                .get("tool_input")
                .and_then(Value::as_object)
                .and_then(|ti| ti.get("command").and_then(Value::as_str))
                .ok_or_else(|| String::from("missing string field `tool_input.command`"))?;
            Ok(CodexAction::Bash(command.to_owned()))
        }
        other => Err(format!("unsupported Codex tool_name `{other}`")),
    }
}

pub fn parse_apply_patch_paths(patch: &str) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Add File:",
            "*** Update File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let target = rest.trim();
                if target.is_empty() {
                    return Err(format!("empty path after `{prefix}`"));
                }
                paths.push(target.to_owned());
            }
        }
    }
    if paths.is_empty() {
        return Err(String::from("apply_patch payload contained no target file paths"));
    }
    Ok(paths)
}

fn evaluate_codex_bash(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err(String::from("empty Bash command"));
    }
    let lower = command.to_ascii_lowercase();
    for needle in CODEX_BASH_FORBIDDEN_SUBSTRINGS {
        if lower.contains(&needle.to_ascii_lowercase()) {
            return Err(format!(
                "Bash command references forbidden token or protected path `{needle}`"
            ));
        }
    }
    Ok(())
}

pub fn parse_antigravity_paths(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.is_empty() {
        return Err(String::from("empty hook payload"));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| format!("malformed hook JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err(String::from("hook payload must be a JSON object"));
    };
    match parse_antigravity_action_from_obj(obj)? {
        CodexAction::Paths(paths) => Ok(paths),
        CodexAction::Bash(_) => Err(String::from("expected file edit tool, got run_command")),
    }
}

fn parse_antigravity_action_from_obj(
    obj: &serde_json::Map<String, Value>,
) -> Result<CodexAction, String> {
    // Prefer real Antigravity protojson schema: { toolCall: { name, args } }.
    let (tool_name, args_obj) =
        if let Some(tool_call) = obj.get("toolCall").and_then(Value::as_object) {
            let Some(name) = tool_call.get("name").and_then(Value::as_str) else {
                return Err(String::from("missing string field `toolCall.name`"));
            };
            let Some(args) = tool_call.get("args").and_then(Value::as_object) else {
                return Err(String::from("missing object field `toolCall.args`"));
            };
            (name, args)
        } else {
            let Some(name) = obj.get("tool_name").and_then(Value::as_str) else {
                return Err(String::from("missing `toolCall.name` or `tool_name`"));
            };
            let Some(args) = obj.get("tool_input").and_then(Value::as_object) else {
                return Err(String::from("missing `toolCall.args` or `tool_input`"));
            };
            (name, args)
        };

    match tool_name {
        "write_file" | "edit_file" | "replace_file_content" | "multi_replace_file_content" => {
            let mut paths = Vec::new();
            for key in ["Path", "path", "TargetFile", "file_path"] {
                if let Some(val) = args_obj.get(key) {
                    let Some(path_str) = val.as_str() else {
                        return Err(format!("argument `{key}` must be a string"));
                    };
                    paths.push(path_str.to_owned());
                }
            }
            if paths.is_empty() {
                return Err(String::from("missing target Path in tool arguments"));
            }
            Ok(CodexAction::Paths(paths))
        }
        "run_command" => {
            let cmd = args_obj
                .get("CommandLine")
                .or_else(|| args_obj.get("command"))
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("missing string field `CommandLine` in run_command"))?;
            Ok(CodexAction::Bash(cmd.to_owned()))
        }
        other => Err(format!("unsupported Antigravity tool `{other}`")),
    }
}

pub fn parse_claude_paths(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.is_empty() {
        return Err(String::from("empty hook payload"));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| format!("malformed hook JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err(String::from("hook payload must be a JSON object"));
    };
    let Some(tool_name) = obj.get("tool_name").and_then(Value::as_str) else {
        return Err(String::from("missing string field `tool_name`"));
    };
    let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
        return Err(String::from("missing object field `tool_input`"));
    };

    match tool_name {
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {}
        other => {
            return Err(format!("unsupported or unexpected tool_name `{other}`"));
        }
    }

    let mut paths = Vec::new();
    for key in ["file_path", "notebook_path", "path"] {
        if let Some(val) = tool_input.get(key) {
            let Some(path_str) = val.as_str() else {
                return Err(format!("`tool_input.{key}` must be a string"));
            };
            paths.push(path_str.to_owned());
        }
    }

    if tool_name == "MultiEdit"
        && let Some(edits) = tool_input.get("edits")
    {
        let Some(arr) = edits.as_array() else {
            return Err(String::from("`tool_input.edits` must be an array"));
        };
        for item in arr {
            if let Some(fp) = item.as_object().and_then(|o| o.get("file_path")) {
                let Some(path_str) = fp.as_str() else {
                    return Err(String::from("`tool_input.edits[].file_path` must be a string"));
                };
                paths.push(path_str.to_owned());
            }
        }
    }

    if paths.is_empty() {
        return Err(String::from("missing target file_path in tool_input"));
    }

    Ok(paths)
}

pub fn evaluate_path_for_role(
    root: &Path,
    config: &StrictRustConfig,
    role: Role,
    raw_path: &str,
) -> Result<(), String> {
    let rel_path = resolve_relative_safe(root, raw_path)?;

    let always_denied = build_role_globset(ALWAYS_DENIED)?;
    if always_denied.is_match(&rel_path) {
        return Err(format!("path `{rel_path}` is always protected"));
    }

    let (writable, denied) = match role {
        Role::Builder => {
            let writable_refs: Vec<&str> = config
                .paths
                .builder_writable
                .iter()
                .map(String::as_str)
                .collect();
            let mut denied_refs: Vec<&str> = config
                .paths
                .builder_never
                .iter()
                .map(String::as_str)
                .collect();
            denied_refs.extend(config.paths.protected.iter().map(String::as_str));
            (
                build_role_globset(&writable_refs)?,
                build_role_globset(&denied_refs)?,
            )
        }
        Role::Verifier => (
            build_role_globset(VERIFIER_WRITABLE)?,
            build_role_globset(VERIFIER_DENIED)?,
        ),
        Role::Reviewer => (
            build_role_globset(REVIEWER_WRITABLE)?,
            build_role_globset(REVIEWER_DENIED)?,
        ),
    };

    if denied.is_match(&rel_path) {
        return Err(format!(
            "path `{rel_path}` is denied for role `{}`",
            role_label(role)
        ));
    }
    if !writable.is_match(&rel_path) {
        return Err(format!(
            "path `{rel_path}` is not writable for role `{}`",
            role_label(role)
        ));
    }

    Ok(())
}

fn build_role_globset(patterns: &[&str]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = GlobBuilder::new(pat)
            .case_insensitive(cfg!(windows))
            .build()
            .map_err(|err| format!("invalid glob `{pat}`: {err}"))?;
        let _ = builder.add(glob);
    }
    builder
        .build()
        .map_err(|err| format!("failed to build globset: {err}"))
}

fn resolve_relative_safe(root: &Path, raw_path: &str) -> Result<String, String> {
    if raw_path.is_empty() {
        return Err(String::from("target path is empty"));
    }
    if raw_path.contains('\0') {
        return Err(String::from("target path contains NUL byte"));
    }

    for segment in raw_path.split(['/', '\\']) {
        if segment == ".." {
            return Err(format!(
                "path `{raw_path}` contains forbidden `..` traversal"
            ));
        }
    }

    let candidate = Path::new(raw_path);
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "path `{raw_path}` contains forbidden `..` traversal"
            ));
        }
    }

    if raw_path.starts_with("\\\\") || raw_path.starts_with("//") {
        return Err(format!(
            "path `{raw_path}` uses a forbidden UNC/network prefix"
        ));
    }

    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed to canonicalize project root: {err}"))?;
    let norm_root = strip_windows_verbatim(&canonical_root);

    let full_target = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        norm_root.join(candidate)
    };

    let mut existing = full_target.as_path();
    let mut trailing: Vec<std::ffi::OsString> = Vec::new();
    let canon_ancestor = loop {
        if existing.exists() || fs::symlink_metadata(existing).is_ok() {
            match fs::canonicalize(existing) {
                Ok(c) => break strip_windows_verbatim(&c),
                Err(_) => {
                    return Err(format!(
                        "could not canonicalize existing path ancestor for `{raw_path}`"
                    ));
                }
            }
        }
        let Some(name) = existing.file_name() else {
            return Err(format!(
                "target path `{raw_path}` has no valid existing ancestor inside project root"
            ));
        };
        trailing.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return Err(format!("target path `{raw_path}` escapes project root"));
        };
        existing = parent;
    };

    let mut resolved = canon_ancestor;
    for part in trailing.into_iter().rev() {
        resolved.push(part);
    }

    let root_str = norm_root.to_string_lossy().replace('\\', "/");
    let resolved_str = resolved.to_string_lossy().replace('\\', "/");

    let rel = strip_root_prefix(&root_str, &resolved_str)
        .ok_or_else(|| format!("path `{raw_path}` resolves outside project root"))?;

    if rel.is_empty() {
        return Err(String::from(
            "target path resolves to project root directory",
        ));
    }

    Ok(rel)
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if cfg!(windows)
        && let Some(stripped) = raw.strip_prefix("\\\\?\\")
    {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

fn strip_root_prefix(root: &str, target: &str) -> Option<String> {
    let root_trimmed = root.trim_end_matches('/');
    let cmp_root = if cfg!(windows) {
        root_trimmed.to_ascii_lowercase()
    } else {
        root_trimmed.to_owned()
    };
    let cmp_target = if cfg!(windows) {
        target.to_ascii_lowercase()
    } else {
        target.to_owned()
    };

    if cmp_target == cmp_root {
        return Some(String::new());
    }
    let with_slash = format!("{cmp_root}/");
    if cmp_target.starts_with(&with_slash) {
        return target.get(with_slash.len()..).map(str::to_owned);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_root_prefix_handles_windows_case() {
        let out = strip_root_prefix("C:/Repo/Proj", "C:/Repo/Proj/crates/a/src/lib.rs");
        assert_eq!(out.as_deref(), Some("crates/a/src/lib.rs"));

        let escaped = strip_root_prefix("C:/Repo/Proj", "C:/Repo/Project2/src/lib.rs");
        assert_eq!(escaped, None);
    }

    #[test]
    fn parse_claude_paths_rejects_malformed() {
        assert!(parse_claude_paths(b"").is_err());
        assert!(parse_claude_paths(b"[]").is_err());
        assert!(
            parse_claude_paths(br#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#).is_err()
        );
        assert!(parse_claude_paths(br#"{"tool_name":"Edit","tool_input":{}}"#).is_err());
        assert!(
            parse_claude_paths(br#"{"tool_name":"Edit","tool_input":{"file_path":42}}"#).is_err()
        );
    }

    #[test]
    fn parse_claude_paths_handles_edit_and_multiedit() {
        let edit =
            br#"{"tool_name":"Edit","tool_input":{"file_path":"crates/app-core/src/lib.rs"}}"#;
        assert_eq!(
            parse_claude_paths(edit).ok(),
            Some(vec![String::from("crates/app-core/src/lib.rs")])
        );

        let multi = br#"{"tool_name":"MultiEdit","tool_input":{"file_path":"crates/app-core/src/lib.rs","edits":[{"file_path":"crates/app-core/tests/behaviour.rs"}]}}"#;
        assert_eq!(
            parse_claude_paths(multi).ok(),
            Some(vec![
                String::from("crates/app-core/src/lib.rs"),
                String::from("crates/app-core/tests/behaviour.rs"),
            ])
        );
    }

    #[test]
    fn parse_apply_patch_extracts_all_directives() {
        let patch = "*** Begin Patch\n*** Add File: crates/app-core/src/a.rs\n*** Update File: crates/app-core/src/b.rs\n*** Delete File: crates/app-core/src/c.rs\n*** Move to: crates/app-core/tests/d.rs\n*** End Patch\n";
        assert_eq!(
            parse_apply_patch_paths(patch).ok(),
            Some(vec![
                String::from("crates/app-core/src/a.rs"),
                String::from("crates/app-core/src/b.rs"),
                String::from("crates/app-core/src/c.rs"),
                String::from("crates/app-core/tests/d.rs"),
            ])
        );
    }
}
