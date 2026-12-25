use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::RunOutput;
use crate::cli::{AgentTool, Role};
use crate::config::load_config;
use crate::hook_policy::role_label;

pub use crate::hook_policy::{evaluate_path_for_role, resolve_project_root};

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

const APPLY_PATCH_PREFIXES: &[&str] = &[
    "*** Add File:",
    "*** Update File:",
    "*** Delete File:",
    "*** Move to:",
];

#[derive(Debug, PartialEq, Eq)]
pub enum CodexAction {
    Paths(Vec<String>),
    Bash(String),
}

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
    let epoch_ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis(),
        Err(err) => return format!("system clock error: {err}; denied write"),
    };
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

#[must_use]
pub fn evaluate_claude_hook(root: &Path, role: Role, payload: &[u8]) -> RunOutput {
    let config = match load_config(root) {
        Ok(loaded) => loaded,
        Err(err) => return deny_output(AgentTool::Claude, role, &format!("{err}")),
    };

    let paths = match parse_claude_paths(payload) {
        Ok(parsed_paths) => parsed_paths,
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
        Ok(loaded) => loaded,
        Err(err) => return deny_output(AgentTool::Codex, role, &format!("{err}")),
    };

    let action = match parse_codex_action(payload) {
        Ok(parsed) => parsed,
        Err(reason) => return deny_output(AgentTool::Codex, role, &reason),
    };
    let action_ctx = ActionEvalCtx {
        root,
        config: &config,
        role,
        tool: AgentTool::Codex,
    };
    evaluate_action(&action_ctx, &action)
}

#[must_use]
pub fn evaluate_antigravity_hook(root: &Path, role: Role, payload: &[u8]) -> RunOutput {
    if payload.is_empty() {
        return deny_output(AgentTool::Antigravity, role, "empty hook payload");
    }
    let value: Value = match serde_json::from_slice(payload) {
        Ok(parsed) => parsed,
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
        Ok(loaded) => loaded,
        Err(err) => return deny_output(AgentTool::Antigravity, role, &format!("{err}")),
    };
    let action = match parse_antigravity_action_from_obj(obj) {
        Ok(parsed) => parsed,
        Err(reason) => return deny_output(AgentTool::Antigravity, role, &reason),
    };
    let action_ctx = ActionEvalCtx {
        root: &project_root,
        config: &config,
        role,
        tool: AgentTool::Antigravity,
    };
    evaluate_action(&action_ctx, &action)
}

struct ActionEvalCtx<'a> {
    root: &'a Path,
    config: &'a crate::config::StrictRustConfig,
    role: Role,
    tool: AgentTool,
}

fn evaluate_action(ctx: &ActionEvalCtx<'_>, action: &CodexAction) -> RunOutput {
    match action {
        CodexAction::Paths(paths) => {
            let denied_reason = paths
                .iter()
                .find_map(|raw_path| evaluate_path_for_role(ctx.root, ctx.config, ctx.role, raw_path).err());
            match denied_reason {
                Some(reason) => deny_output(ctx.tool, ctx.role, &reason),
                None => allow_output(ctx.tool),
            }
        }
        CodexAction::Bash(command) => match evaluate_codex_bash(command) {
            Ok(()) => allow_output(ctx.tool),
            Err(reason) => deny_output(ctx.tool, ctx.role, &reason),
        },
    }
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
                .and_then(|input| {
                    input
                        .get("patch")
                        .or_else(|| input.get("input"))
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
                .and_then(|input| input.get("command").and_then(Value::as_str))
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
        let Some((prefix, rest)) = APPLY_PATCH_PREFIXES
            .iter()
            .find_map(|prefix| trimmed.strip_prefix(prefix).map(|tail| (*prefix, tail)))
        else {
            continue;
        };
        let target = rest.trim();
        if target.is_empty() {
            return Err(format!("empty path after `{prefix}`"));
        }
        paths.push(target.to_owned());
    }
    if paths.is_empty() {
        return Err(String::from(
            "apply_patch payload contained no target file paths",
        ));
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
            let name = tool_call
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("missing string field `toolCall.name`"))?;
            let args = tool_call
                .get("args")
                .and_then(Value::as_object)
                .ok_or_else(|| String::from("missing object field `toolCall.args`"))?;
            (name, args)
        } else {
            let name = obj
                .get("tool_name")
                .and_then(Value::as_str)
                .ok_or_else(|| String::from("missing `toolCall.name` or `tool_name`"))?;
            let args = obj
                .get("tool_input")
                .and_then(Value::as_object)
                .ok_or_else(|| String::from("missing `toolCall.args` or `tool_input`"))?;
            (name, args)
        };

    match tool_name {
        "write_file" | "edit_file" | "replace_file_content" | "multi_replace_file_content" => {
            extract_string_paths(args_obj, &["Path", "path", "TargetFile", "file_path"])
                .map(CodexAction::Paths)
        }
        "run_command" => {
            let cmd = args_obj
                .get("CommandLine")
                .or_else(|| args_obj.get("command"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    String::from("missing string field `CommandLine` in run_command")
                })?;
            Ok(CodexAction::Bash(cmd.to_owned()))
        }
        other => Err(format!("unsupported Antigravity tool `{other}`")),
    }
}

fn extract_string_paths(
    args_obj: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    for key in keys {
        let Some(val) = args_obj.get(*key) else {
            continue;
        };
        let Some(path_str) = val.as_str() else {
            return Err(format!("argument `{key}` must be a string"));
        };
        paths.push(path_str.to_owned());
    }
    if paths.is_empty() {
        return Err(String::from("missing target Path in tool arguments"));
    }
    Ok(paths)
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
        other => return Err(format!("unsupported or unexpected tool_name `{other}`")),
    }

    let mut paths = extract_claude_direct_paths(tool_input)?;
    if tool_name == "MultiEdit" {
        append_multiedit_paths(tool_input, &mut paths)?;
    }
    if paths.is_empty() {
        return Err(String::from("missing target file_path in tool_input"));
    }
    Ok(paths)
}

fn extract_claude_direct_paths(
    tool_input: &serde_json::Map<String, Value>,
) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    for key in ["file_path", "notebook_path", "path"] {
        let Some(val) = tool_input.get(key) else {
            continue;
        };
        let Some(path_str) = val.as_str() else {
            return Err(format!("`tool_input.{key}` must be a string"));
        };
        paths.push(path_str.to_owned());
    }
    Ok(paths)
}

fn append_multiedit_paths(
    tool_input: &serde_json::Map<String, Value>,
    paths: &mut Vec<String>,
) -> Result<(), String> {
    let Some(edits) = tool_input.get("edits") else {
        return Ok(());
    };
    let Some(edit_list) = edits.as_array() else {
        return Err(String::from("`tool_input.edits` must be an array"));
    };
    for edit in edit_list {
        let Some(file_path) = edit.as_object().and_then(|obj| obj.get("file_path")) else {
            continue;
        };
        let Some(path_str) = file_path.as_str() else {
            return Err(String::from(
                "`tool_input.edits[].file_path` must be a string",
            ));
        };
        paths.push(path_str.to_owned());
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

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
