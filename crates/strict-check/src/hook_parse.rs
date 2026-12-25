use std::fs;
use std::path::Path;

use serde_json::Value;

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

pub(crate) fn parse_claude_action(root: &Path, payload: &[u8]) -> Result<CodexAction, String> {
    if payload.is_empty() {
        return Err(String::from("empty hook payload"));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| format!("malformed hook JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err(String::from("hook payload must be a JSON object"));
    };
    if obj.get("tool_name").and_then(Value::as_str) == Some("Bash") {
        let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
            return Err(String::from("missing object field `tool_input`"));
        };
        check_command_cwd_matches_root(root, tool_input)?;
        let cmd = extract_single_command(tool_input, &["command", "CommandLine"])?;
        return Ok(CodexAction::Bash(cmd));
    }
    parse_claude_paths(payload).map(CodexAction::Paths)
}

pub fn parse_codex_action(payload: &[u8]) -> Result<CodexAction, String> {
    parse_codex_action_with_root(None, payload)
}

pub(crate) fn parse_codex_action_with_root(
    root: Option<&Path>,
    payload: &[u8],
) -> Result<CodexAction, String> {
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
        "apply_patch" => parse_codex_apply_patch_action(obj),
        "Edit" | "Write" => {
            let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
                return Err(String::from("missing object field `tool_input`"));
            };
            extract_string_paths(tool_input, &["file_path", "path"]).map(CodexAction::Paths)
        }
        "Bash" => {
            let Some(tool_input) = obj.get("tool_input").and_then(Value::as_object) else {
                return Err(String::from("missing object field `tool_input`"));
            };
            if let Some(proj_root) = root {
                check_command_cwd_matches_root(proj_root, tool_input)?;
            }
            let command = extract_single_command(tool_input, &["command", "CommandLine"])?;
            Ok(CodexAction::Bash(command))
        }
        other => Err(format!("unsupported Codex tool_name `{other}`")),
    }
}

fn parse_codex_apply_patch_action(
    obj: &serde_json::Map<String, Value>,
) -> Result<CodexAction, String> {
    let mut patch_texts = collect_patch_input_texts(obj)?;
    if let Some(text) = obj.get("input").and_then(Value::as_str) {
        patch_texts.push(text.to_owned());
    }
    if patch_texts.is_empty() {
        return Err(String::from("missing patch text for apply_patch"));
    }
    let mut paths = Vec::new();
    for patch_text in &patch_texts {
        paths.extend(parse_apply_patch_paths(patch_text)?);
    }
    Ok(CodexAction::Paths(paths))
}

fn collect_patch_input_texts(obj: &serde_json::Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(tool_input) = obj.get("tool_input") else {
        return Ok(Vec::new());
    };
    if let Some(text) = tool_input.as_str() {
        return Ok(vec![text.to_owned()]);
    }
    let Some(input_obj) = tool_input.as_object() else {
        return Ok(Vec::new());
    };
    let mut texts = Vec::new();
    for key in ["patch", "input"] {
        let Some(val) = input_obj.get(key) else {
            continue;
        };
        let Some(text) = val.as_str() else {
            return Err(format!("`tool_input.{key}` must be a string"));
        };
        texts.push(text.to_owned());
    }
    Ok(texts)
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

pub fn parse_antigravity_paths(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.is_empty() {
        return Err(String::from("empty hook payload"));
    }
    let value: Value =
        serde_json::from_slice(payload).map_err(|err| format!("malformed hook JSON: {err}"))?;
    let Some(obj) = value.as_object() else {
        return Err(String::from("hook payload must be a JSON object"));
    };
    match parse_antigravity_action_from_obj(None, obj)? {
        CodexAction::Paths(paths) => Ok(paths),
        CodexAction::Bash(_) => Err(String::from("expected file edit tool, got run_command")),
    }
}

pub(crate) fn parse_antigravity_action_from_obj(
    root: Option<&Path>,
    obj: &serde_json::Map<String, Value>,
) -> Result<CodexAction, String> {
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
            if let Some(proj_root) = root {
                check_command_cwd_matches_root(proj_root, args_obj)?;
            }
            let cmd = extract_single_command(args_obj, &["CommandLine", "command"])?;
            Ok(CodexAction::Bash(cmd))
        }
        other => Err(format!("unsupported Antigravity tool `{other}`")),
    }
}

fn check_command_cwd_matches_root(
    root: &Path,
    args_obj: &serde_json::Map<String, Value>,
) -> Result<(), String> {
    let canon_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(_) => root.to_path_buf(),
    };
    for key in ["Cwd", "cwd", "workdir", "working_directory"] {
        let Some(val) = args_obj.get(key) else {
            continue;
        };
        let Some(cwd_str) = val.as_str() else {
            return Err(format!("argument `{key}` must be a string"));
        };
        if cwd_str.trim().is_empty() {
            return Err(format!("argument `{key}` cannot be empty"));
        }
        let canon_cwd = fs::canonicalize(Path::new(cwd_str))
            .map_err(|err| format!("command `{key}` `{cwd_str}` could not be resolved: {err}"))?;
        if !same_canonical_dir(&canon_root, &canon_cwd) {
            return Err(format!("command `{key}` `{cwd_str}` does not match project root"));
        }
    }
    Ok(())
}

fn same_canonical_dir(root: &Path, cand: &Path) -> bool {
    let norm = |path: &Path| {
        let raw = path.to_string_lossy();
        let trimmed = if cfg!(windows) {
            raw.strip_prefix("\\\\?\\").unwrap_or(&raw)
        } else {
            &raw
        };
        let slashes = trimmed.replace('\\', "/").trim_end_matches('/').to_owned();
        if cfg!(windows) {
            slashes.to_ascii_lowercase()
        } else {
            slashes
        }
    };
    norm(root) == norm(cand)
}

fn extract_single_command(
    args_obj: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<String, String> {
    let mut cmds = Vec::new();
    for key in keys {
        let Some(val) = args_obj.get(*key) else {
            continue;
        };
        let Some(cmd_str) = val.as_str() else {
            return Err(format!("argument `{key}` must be a string"));
        };
        cmds.push(cmd_str.to_owned());
    }
    let Some(first) = cmds.first() else {
        return Err(String::from("missing string field `CommandLine`/`command`"));
    };
    if cmds.iter().any(|cmd| cmd != first) {
        return Err(String::from("conflicting command fields in hook payload"));
    }
    Ok(first.clone())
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
