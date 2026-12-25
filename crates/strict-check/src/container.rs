use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::RunOutput;
use crate::StrictCheckError;
use crate::cli::{ContainerEngine, Role};
use crate::config::{discover_workspace_members, normalize_rel_path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    pub host_rel: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub mounts: Vec<MountSpec>,
}

const ROOT_RO_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "strict-rust.toml",
    "strict-rust.lock",
    "strict-rust.waivers.toml",
    "AGENTS.md",
    "CLAUDE.md",
];

const ROOT_RO_DIRS: &[&str] = &[
    ".git", ".cargo", ".github", ".claude", ".codex", ".agents", "spec", "review",
];

pub fn build_container_invocation(
    root: &Path,
    role: Role,
    engine: ContainerEngine,
    child_cmd: &[String],
) -> Result<ContainerInvocation, StrictCheckError> {
    if child_cmd.is_empty() {
        return Err(StrictCheckError::Config(String::from(
            "no agent command provided after `--`",
        )));
    }

    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut mounts = vec![MountSpec {
        host_rel: String::from("."),
        read_only: false,
    }];

    for dir in ROOT_RO_DIRS {
        if root.join(dir).is_dir() {
            mounts.push(MountSpec {
                host_rel: String::from(*dir),
                read_only: true,
            });
        }
    }
    for file in ROOT_RO_FILES {
        if root.join(file).is_file() {
            mounts.push(MountSpec {
                host_rel: String::from(*file),
                read_only: true,
            });
        }
    }

    let members = discover_workspace_members(root).unwrap_or_else(|_| Vec::new());
    for member in members {
        let Some(member_rel) = normalize_rel_path(root, &member) else {
            continue;
        };
        let is_shim = member_rel.starts_with("crates/shim-");

        // Mount entire crate dir read-only first so new sibling files (e.g. crates/x/Cargo.toml) cannot be created.
        mounts.push(MountSpec {
            host_rel: member_rel.clone(),
            read_only: true,
        });

        match role {
            Role::Builder => {
                if !is_shim && member.join("src").is_dir() {
                    mounts.push(MountSpec {
                        host_rel: format!("{member_rel}/src"),
                        read_only: false,
                    });
                    for test_file in find_tests_rs(&member.join("src")) {
                        if let Some(rel) = normalize_rel_path(root, &test_file) {
                            mounts.push(MountSpec {
                                host_rel: rel,
                                read_only: true,
                            });
                        }
                    }
                }
            }
            Role::Verifier => {
                if member.join("tests").is_dir() {
                    mounts.push(MountSpec {
                        host_rel: format!("{member_rel}/tests"),
                        read_only: false,
                    });
                }
                if member.join("src").is_dir() {
                    for test_file in find_tests_rs(&member.join("src")) {
                        if let Some(rel) = normalize_rel_path(root, &test_file) {
                            mounts.push(MountSpec {
                                host_rel: rel,
                                read_only: false,
                            });
                        }
                    }
                }
            }
            Role::Reviewer => {}
        }
    }

    if matches!(role, Role::Verifier) {
        if root.join("spec").is_dir() {
            mounts.push(MountSpec {
                host_rel: String::from("spec"),
                read_only: false,
            });
        }
        if root.join("proptest-regressions").is_dir() {
            mounts.push(MountSpec {
                host_rel: String::from("proptest-regressions"),
                read_only: false,
            });
        }
    }
    if matches!(role, Role::Reviewer) {
        if root.join("review").is_dir() {
            mounts.push(MountSpec {
                host_rel: String::from("review"),
                read_only: false,
            });
        }
        if root.join(".cargo/mutants.toml").is_file() {
            mounts.push(MountSpec {
                host_rel: String::from(".cargo/mutants.toml"),
                read_only: false,
            });
        }
    }

    let root_str = canon_root.to_string_lossy().replace('\\', "/");
    let (program, mut args) = match engine {
        ContainerEngine::Docker | ContainerEngine::Podman => {
            let bin = match engine {
                ContainerEngine::Docker => "docker",
                ContainerEngine::Podman => "podman",
                ContainerEngine::Bwrap => "bwrap",
            };
            let mut a = vec![
                String::from("run"),
                String::from("--rm"),
                String::from("--network=none"),
                String::from("-w"),
                String::from("/workspace"),
            ];
            for m in &mounts {
                let host = if m.host_rel == "." {
                    root_str.clone()
                } else {
                    format!("{root_str}/{}", m.host_rel)
                };
                let container = if m.host_rel == "." {
                    String::from("/workspace")
                } else {
                    format!("/workspace/{}", m.host_rel)
                };
                let mode = if m.read_only { "ro" } else { "rw" };
                a.push(String::from("-v"));
                a.push(format!("{host}:{container}:{mode}"));
            }
            a.push(String::from("rust:1.99.1"));
            (String::from(bin), a)
        }
        ContainerEngine::Bwrap => {
            let mut a = vec![
                String::from("--unshare-net"),
                String::from("--ro-bind"),
                String::from("/"),
                String::from("/"),
                String::from("--dev"),
                String::from("/dev"),
                String::from("--proc"),
                String::from("/proc"),
                String::from("--chdir"),
                String::from("/workspace"),
            ];
            for m in &mounts {
                let host = if m.host_rel == "." {
                    root_str.clone()
                } else {
                    format!("{root_str}/{}", m.host_rel)
                };
                let container = if m.host_rel == "." {
                    String::from("/workspace")
                } else {
                    format!("/workspace/{}", m.host_rel)
                };
                a.push(String::from(if m.read_only {
                    "--ro-bind"
                } else {
                    "--bind"
                }));
                a.push(host);
                a.push(container);
            }
            a.push(String::from("--"));
            (String::from("bwrap"), a)
        }
    };

    for part in child_cmd {
        args.push(part.clone());
    }

    Ok(ContainerInvocation {
        program,
        args,
        mounts,
    })
}

fn find_tests_rs(src_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(src_dir).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_type().is_file()
            && entry.file_name().to_str() == Some("tests.rs")
        {
            found.push(entry.path().to_path_buf());
        }
    }
    found.sort();
    found
}

#[must_use]
pub fn run_container(
    root: &Path,
    role: Role,
    engine: Option<ContainerEngine>,
    child_cmd: &[String],
) -> RunOutput {
    let chosen = engine.unwrap_or(ContainerEngine::Docker);
    let invocation = match build_container_invocation(root, role, chosen, child_cmd) {
        Ok(inv) => inv,
        Err(err) => {
            return RunOutput {
                stdout: String::new(),
                stderr: format!("strict-check run: {err}\n"),
                exit_code: 1,
            };
        }
    };

    #[cfg(target_os = "linux")]
    {
        let mut cmd = std::process::Command::new(&invocation.program);
        cmd.args(&invocation.args);
        match cmd.status() {
            Ok(status) => {
                let code = status
                    .code()
                    .and_then(|c| u8::try_from(c).ok())
                    .unwrap_or(1);
                RunOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: code,
                }
            }
            Err(err) => RunOutput {
                stdout: String::new(),
                stderr: format!("strict-check run: failed to launch `{}`: {err}\n", invocation.program),
                exit_code: 1,
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _inv = invocation;
        RunOutput {
            stdout: String::new(),
            stderr: String::from(
                "strict-check run: container wrapper execution is Linux-only in the MVP (SPEC section 10). Run inside Linux or WSL2.\n",
            ),
            exit_code: 1,
        }
    }
}
