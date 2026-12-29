pub const CLAUDE_BUILDER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/crates/*/src/**)",
      "Bash(cargo check:*)",
      "Bash(cargo clippy:*)",
      "Bash(cargo nextest:*)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/crates/*/src/**/tests.rs)",
      "Edit(/crates/*/src/**/tests/**)",
      "Edit(/crates/shim-*/**)",
      "Edit(/crates/*/tests/**)",
      "Edit(/crates/*/benches/**)",
      "Edit(/crates/*/examples/**)",
      "Edit(/crates/*/build.rs)",
      "Edit(/crates/*/Cargo.toml)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/**/clippy.toml)",
      "Edit(/**/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/strict-rust.*)",
      "Edit(/spec/**)",
      "Edit(/review/**)",
      "Edit(/proptest-regressions/**)",
      "Edit(/.cargo/**)",
      "Edit(/**/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.claude/**)",
      "Edit(/.github/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/.git/**)",
      "Edit(/.gitignore)",
      "Edit(/**/.gitignore)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role builder --tool claude"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "strict-check fast --hook --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

pub const CLAUDE_VERIFIER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/crates/*/tests/**)",
      "Edit(/crates/*/src/**/tests.rs)",
      "Edit(/crates/*/src/**/tests/**)",
      "Edit(/spec/**)",
      "Edit(/proptest-regressions/**)",
      "Bash(cargo check:*)",
      "Bash(cargo clippy:*)",
      "Bash(cargo nextest:*)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/review/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/crates/*/Cargo.toml)",
      "Edit(/crates/*/build.rs)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/**/clippy.toml)",
      "Edit(/**/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.cargo/**)",
      "Edit(/**/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.claude/**)",
      "Edit(/.github/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/.git/**)",
      "Edit(/.gitignore)",
      "Edit(/**/.gitignore)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role verifier --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

pub const CLAUDE_REVIEWER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/review/**)",
      "Edit(/.cargo/mutants.toml)",
      "Bash(cargo nextest list:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/crates/**)",
      "Edit(/spec/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/**/clippy.toml)",
      "Edit(/**/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.cargo/config)",
      "Edit(/.cargo/config.toml)",
      "Edit(/crates/**/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.git/**)",
      "Edit(/.gitignore)",
      "Edit(/**/.gitignore)",
      "Edit(/proptest-regressions/**)",
      "Edit(/.github/**)",
      "Edit(/.claude/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)",
      "Edit(/review/spec-*)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role reviewer --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

pub const CLAUDE_SPEC_AUTHOR_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/spec/**)",
      "Bash(strict-check fast:*)",
      "Bash(git status:*)",
      "Bash(git diff:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/review/**)",
      "Edit(/crates/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/**/clippy.toml)",
      "Edit(/**/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.cargo/**)",
      "Edit(/**/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.github/**)",
      "Edit(/.claude/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/.git/**)",
      "Edit(/.gitignore)",
      "Edit(/**/.gitignore)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)",
      "Edit(/proptest-regressions/**)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role spec-author --tool claude"
          }
        ]
      }
    ]
  }
}
"#;

pub const CLAUDE_SPEC_REVIEWER_SETTINGS_JSON: &str = r#"{
  "permissions": {
    "disableBypassPermissionsMode": "disable",
    "allow": [
      "Edit(/review/spec-*.json)",
      "Bash(strict-check fast:*)"
    ],
    "deny": [
      "Edit(/strict-rust.*)",
      "Edit(/crates/**)",
      "Edit(/spec/**)",
      "Edit(/Cargo.toml)",
      "Edit(/Cargo.lock)",
      "Edit(/clippy.toml)",
      "Edit(/.clippy.toml)",
      "Edit(/**/clippy.toml)",
      "Edit(/**/.clippy.toml)",
      "Edit(/deny.toml)",
      "Edit(/rust-toolchain.toml)",
      "Edit(/.cargo/**)",
      "Edit(/**/.cargo/**)",
      "Edit(/.config/**)",
      "Edit(/.github/**)",
      "Edit(/.claude/**)",
      "Edit(/.codex/**)",
      "Edit(/.agents/**)",
      "Edit(/.git/**)",
      "Edit(/.gitignore)",
      "Edit(/**/.gitignore)",
      "Edit(/AGENTS.md)",
      "Edit(/CLAUDE.md)",
      "Edit(/proptest-regressions/**)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": {
      "allowedDomains": []
    }
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "strict-check hook --role spec-reviewer --tool claude"
          }
        ]
      }
    ]
  }
}
"#;
