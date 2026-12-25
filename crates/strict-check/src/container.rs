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
                    .and_then(|raw_code| u8::try_from(raw_code).ok())
                    .unwrap_or(1);
                RunOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: code,
                }
            }
            Err(err) => RunOutput {
                stdout: String::new(),
                stderr: format!(
                    "strict-check run: failed to launch `{}`: {err}\n",
                    invocation.program
                ),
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

    let canon_root = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(_) => root.to_path_buf(),
    };
    let mut mounts = collect_root_mounts(root);
    let members = discover_workspace_members(root)?;
    for member in &members {
        let Some(member_rel) = normalize_rel_path(root, member) else {
            continue;
        };
        // Mount entire crate dir read-only first so new sibling files (e.g. crates/x/Cargo.toml) cannot be created.
        mounts.push(MountSpec {
            host_rel: member_rel.clone(),
            read_only: true,
        });
        let test_files = find_tests_rs(&member.join("src"));
        let member_ctx = MemberMountCtx {
            root,
            role,
            member,
            member_rel: &member_rel,
            test_files: &test_files,
        };
        mounts.extend(build_member_role_mounts(&member_ctx));
    }
    collect_role_extra_mounts(root, role, &mut mounts);

    let root_str = canon_root.to_string_lossy().replace('\\', "/");
    let (program, mut args) = match engine {
        ContainerEngine::Docker => (
            String::from("docker"),
            render_docker_args(&root_str, &mounts),
        ),
        ContainerEngine::Podman => (
            String::from("podman"),
            render_docker_args(&root_str, &mounts),
        ),
        ContainerEngine::Bwrap => (
            String::from("bwrap"),
            render_bwrap_args(&root_str, &mounts),
        ),
    };
    args.extend(child_cmd.iter().cloned());

    Ok(ContainerInvocation {
        program,
        args,
        mounts,
    })
}

fn collect_root_mounts(root: &Path) -> Vec<MountSpec> {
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
    mounts
}

struct MemberMountCtx<'a> {
    root: &'a Path,
    role: Role,
    member: &'a Path,
    member_rel: &'a str,
    test_files: &'a [PathBuf],
}

fn build_member_role_mounts(ctx: &MemberMountCtx<'_>) -> Vec<MountSpec> {
    let mut mounts = Vec::new();
    match ctx.role {
        Role::Reviewer => {}
        Role::Builder => {
            if ctx.member_rel.starts_with("crates/shim-") || !ctx.member.join("src").is_dir() {
                return mounts;
            }
            mounts.push(MountSpec {
                host_rel: format!("{}/src", ctx.member_rel),
                read_only: false,
            });
            mounts.extend(ctx.test_files.iter().filter_map(|test_file| {
                normalize_rel_path(ctx.root, test_file).map(|host_rel| MountSpec {
                    host_rel,
                    read_only: true,
                })
            }));
        }
        Role::Verifier => {
            if ctx.member.join("tests").is_dir() {
                mounts.push(MountSpec {
                    host_rel: format!("{}/tests", ctx.member_rel),
                    read_only: false,
                });
            }
            mounts.extend(ctx.test_files.iter().filter_map(|test_file| {
                normalize_rel_path(ctx.root, test_file).map(|host_rel| MountSpec {
                    host_rel,
                    read_only: false,
                })
            }));
        }
    }
    mounts
}

fn find_tests_rs(src_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(src_dir).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_type().is_file() && entry.file_name().to_str() == Some("tests.rs") {
            found.push(entry.path().to_path_buf());
        }
    }
    found.sort();
    found
}

fn collect_role_extra_mounts(root: &Path, role: Role, mounts: &mut Vec<MountSpec>) {
    match role {
        Role::Builder => {}
        Role::Verifier => {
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
        Role::Reviewer => {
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
    }
}

fn render_docker_args(root_str: &str, mounts: &[MountSpec]) -> Vec<String> {
    let mut args = vec![
        String::from("run"),
        String::from("--rm"),
        String::from("--network=none"),
        String::from("-w"),
        String::from("/workspace"),
    ];
    for mount in mounts {
        let (host, container) = mount_paths(root_str, &mount.host_rel);
        let mode = if mount.read_only { "ro" } else { "rw" };
        args.push(String::from("-v"));
        args.push(format!("{host}:{container}:{mode}"));
    }
    args.push(String::from("rust:1.99.1"));
    args
}

fn render_bwrap_args(root_str: &str, mounts: &[MountSpec]) -> Vec<String> {
    let mut args = vec![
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
    for mount in mounts {
        let (host, container) = mount_paths(root_str, &mount.host_rel);
        args.push(String::from(if mount.read_only {
            "--ro-bind"
        } else {
            "--bind"
        }));
        args.push(host);
        args.push(container);
    }
    args.push(String::from("--"));
    args
}

fn mount_paths(root_str: &str, host_rel: &str) -> (String, String) {
    if host_rel == "." {
        (root_str.to_owned(), String::from("/workspace"))
    } else {
        (
            format!("{root_str}/{host_rel}"),
            format!("/workspace/{host_rel}"),
        )
    }
}
