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
    ".clippy.toml",
    "deny.toml",
    "rust-toolchain.toml",
    "strict-rust.toml",
    "strict-rust.lock",
    "strict-rust.waivers.toml",
    "AGENTS.md",
    "CLAUDE.md",
];

const ROOT_RO_DIRS: &[&str] = &[
    ".git",
    ".cargo",
    ".config",
    ".github",
    ".claude",
    ".codex",
    ".agents",
    "spec",
    "review",
    "proptest-regressions",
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
        let before_review = snapshot_review_entries(root);
        let mut cmd = std::process::Command::new(&invocation.program);
        cmd.args(&invocation.args);
        match cmd.status() {
            Ok(status) => {
                if let Some(err_msg) = enforce_review_isolation(root, role, &before_review) {
                    return RunOutput {
                        stdout: String::new(),
                        stderr: err_msg,
                        exit_code: 1,
                    };
                }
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

pub fn enforce_review_isolation(
    root: &Path,
    role: Role,
    before: &std::collections::BTreeSet<std::ffi::OsString>,
) -> Option<String> {
    let protect_spec = match role {
        Role::Reviewer => true,
        Role::SpecReviewer => false,
        Role::Builder | Role::Verifier | Role::SpecAuthor => return None,
    };
    let after = snapshot_review_entries(root);
    let mut violations = Vec::new();
    for os_name in after.difference(before) {
        let is_violation = match os_name.to_str() {
            None => true,
            Some(name) => name.to_ascii_lowercase().starts_with("spec-") == protect_spec,
        };
        if !is_violation {
            continue;
        }
        remove_review_entry(&root.join("review").join(os_name));
        violations.push(os_name.to_string_lossy().into_owned());
    }
    if violations.is_empty() {
        None
    } else {
        Some(format!(
            "strict-check run: role created forbidden sibling review files (removed): {}\n",
            violations.join(", ")
        ))
    }
}

fn remove_review_entry(target: &Path) {
    let res = match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => remove_symlink_entry(target),
        Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(target),
        Ok(_) => fs::remove_file(target),
        Err(err) => Err(err),
    };
    if let Err(err) = res {
        eprintln!(
            "strict-check run: failed to remove forbidden review file `{}`: {err}",
            target.display()
        );
    }
}

fn remove_symlink_entry(target: &Path) -> std::io::Result<()> {
    let err = match fs::remove_file(target) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    if cfg!(windows) {
        return fs::remove_dir(target);
    }
    Err(err)
}

pub fn snapshot_review_entries(root: &Path) -> std::collections::BTreeSet<std::ffi::OsString> {
    let mut names = std::collections::BTreeSet::new();
    let Ok(entries) = fs::read_dir(root.join("review")) else {
        return names;
    };
    for entry in entries.flatten() {
        names.insert(entry.file_name());
    }
    names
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
    if root.join("crates").is_dir() {
        // Mount crates/ itself read-only before per-member mounts so new sibling crates (e.g. crates/x/Cargo.toml) cannot be created.
        mounts.push(MountSpec {
            host_rel: String::from("crates"),
            read_only: true,
        });
    }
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
        let test_paths = find_src_test_paths(&member.join("src"));
        let member_ctx = MemberMountCtx {
            root,
            role,
            member,
            member_rel: &member_rel,
            test_paths: &test_paths,
        };
        mounts.extend(build_member_role_mounts(&member_ctx));
    }
    collect_role_extra_mounts(root, role, &mut mounts);
    dedupe_mounts_last_wins(&mut mounts);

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
        read_only: true,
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
    test_paths: &'a [PathBuf],
}

fn build_member_role_mounts(ctx: &MemberMountCtx<'_>) -> Vec<MountSpec> {
    let mut mounts = Vec::new();
    match ctx.role {
        Role::Reviewer | Role::SpecAuthor | Role::SpecReviewer => {}
        Role::Builder => {
            if ctx.member_rel.starts_with("crates/shim-") || !ctx.member.join("src").is_dir() {
                return mounts;
            }
            mounts.push(MountSpec {
                host_rel: format!("{}/src", ctx.member_rel),
                read_only: false,
            });
            mounts.extend(ctx.test_paths.iter().filter_map(|test_path| {
                normalize_rel_path(ctx.root, test_path).map(|host_rel| MountSpec {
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
            mounts.extend(ctx.test_paths.iter().filter_map(|test_path| {
                normalize_rel_path(ctx.root, test_path).map(|host_rel| MountSpec {
                    host_rel,
                    read_only: false,
                })
            }));
        }
    }
    mounts
}

fn find_src_test_paths(src_dir: &Path) -> Vec<PathBuf> {
    if !src_dir.is_dir() {
        return Vec::new();
    }
    let mut raw = Vec::new();
    for entry in WalkDir::new(src_dir).follow_links(false) {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name().to_str();
        let is_tests_file = entry.file_type().is_file() && name == Some("tests.rs");
        let is_tests_dir = entry.file_type().is_dir() && name == Some("tests");
        if is_tests_file || is_tests_dir {
            raw.push(entry.path().to_path_buf());
        }
    }
    raw.sort();
    let mut deduped: Vec<PathBuf> = Vec::new();
    for path in raw {
        let covered_by_dir = deduped
            .iter()
            .any(|existing| existing.is_dir() && path.starts_with(existing));
        if !covered_by_dir {
            deduped.push(path);
        }
    }
    deduped
}

fn collect_role_extra_mounts(root: &Path, role: Role, mounts: &mut Vec<MountSpec>) {
    let push_if_dir = |rel: &str, out: &mut Vec<MountSpec>| {
        if root.join(rel).is_dir() {
            out.push(MountSpec {
                host_rel: String::from(rel),
                read_only: false,
            });
        }
    };
    match role {
        Role::Builder => push_if_dir("target", mounts),
        Role::Verifier => {
            for rel in ["target", "spec", "proptest-regressions"] {
                push_if_dir(rel, mounts);
            }
        }
        Role::Reviewer => {
            push_if_dir("review", mounts);
            push_review_ro_overlays(root, true, mounts);
            if root.join(".cargo/mutants.toml").is_file() {
                mounts.push(MountSpec {
                    host_rel: String::from(".cargo/mutants.toml"),
                    read_only: false,
                });
            }
        }
        Role::SpecAuthor => push_if_dir("spec", mounts),
        Role::SpecReviewer => {
            push_if_dir("review", mounts);
            push_review_ro_overlays(root, false, mounts);
        }
    }
}

fn push_review_ro_overlays(root: &Path, protect_spec_files: bool, mounts: &mut Vec<MountSpec>) {
    let Ok(entries) = fs::read_dir(root.join("review")) else {
        return;
    };
    let mut overlay_names = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let is_spec = name.to_ascii_lowercase().starts_with("spec-");
        if is_spec == protect_spec_files {
            overlay_names.push(name);
        }
    }
    overlay_names.sort();
    for name in overlay_names {
        mounts.push(MountSpec {
            host_rel: format!("review/{name}"),
            read_only: true,
        });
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
        String::from("--tmpfs"),
        String::from("/tmp"),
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

fn dedupe_mounts_last_wins(mounts: &mut Vec<MountSpec>) {
    let mut deduped: Vec<MountSpec> = Vec::with_capacity(mounts.len());
    for mount in mounts.drain(..) {
        deduped.retain(|existing| existing.host_rel != mount.host_rel);
        deduped.push(mount);
    }
    *mounts = deduped;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn container_mounts_protect_crates_dir_configs_and_nested_tests_dirs() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let root = tmp.path();
        assert!(
            fs::write(
                root.join("Cargo.toml"),
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n",
            )
            .is_ok()
        );
        assert!(fs::create_dir_all(root.join(".config")).is_ok());
        assert!(fs::create_dir_all(root.join("proptest-regressions")).is_ok());
        assert!(fs::write(root.join(".clippy.toml"), "").is_ok());
        assert!(fs::create_dir_all(root.join("crates/app-core/src/sub/tests")).is_ok());
        assert!(
            fs::write(
                root.join("crates/app-core/Cargo.toml"),
                "[package]\nname = \"app-core\"\n",
            )
            .is_ok()
        );
        assert!(fs::write(root.join("crates/app-core/src/lib.rs"), "").is_ok());
        assert!(fs::write(root.join("crates/app-core/src/sub/tests/mod.rs"), "").is_ok());

        let cmd = vec![String::from("echo"), String::from("ok")];
        let Ok(builder_inv) = build_container_invocation(root, Role::Builder, ContainerEngine::Bwrap, &cmd) else {
            return;
        };
        let crates_ro = builder_inv
            .mounts
            .iter()
            .position(|mount| mount.host_rel == "crates" && mount.read_only);
        let member_ro = builder_inv
            .mounts
            .iter()
            .position(|mount| mount.host_rel == "crates/app-core" && mount.read_only);
        let src_rw = builder_inv
            .mounts
            .iter()
            .position(|mount| mount.host_rel == "crates/app-core/src" && !mount.read_only);
        let tests_dir_ro = builder_inv
            .mounts
            .iter()
            .position(|mount| mount.host_rel == "crates/app-core/src/sub/tests" && mount.read_only);

        assert!(crates_ro.is_some());
        assert!(crates_ro < member_ro && member_ro < src_rw && src_rw < tests_dir_ro);
        assert!(
            builder_inv
                .mounts
                .iter()
                .any(|mount| mount.host_rel == ".clippy.toml" && mount.read_only)
        );
        assert!(
            builder_inv
                .mounts
                .iter()
                .any(|mount| mount.host_rel == ".config" && mount.read_only)
        );
        assert!(
            builder_inv
                .mounts
                .iter()
                .any(|mount| mount.host_rel == "proptest-regressions" && mount.read_only)
        );
        assert!(
            builder_inv
                .args
                .windows(2)
                .any(|pair| pair == ["--tmpfs", "/tmp"])
        );

        let Ok(verifier_inv) = build_container_invocation(root, Role::Verifier, ContainerEngine::Docker, &cmd) else {
            return;
        };
        assert!(
            verifier_inv
                .mounts
                .iter()
                .any(|mount| mount.host_rel == "crates/app-core/src/sub/tests" && !mount.read_only)
        );
    }

    #[test]
    fn all_roles_emit_unique_mount_points() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let root = tmp.path();
        assert!(fs::write(root.join("Cargo.toml"), "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n").is_ok());
        assert!(fs::create_dir_all(root.join("review")).is_ok());
        assert!(fs::create_dir_all(root.join("spec")).is_ok());
        assert!(fs::write(root.join("review/spec-001.json"), "{}").is_ok());
        let cmd = vec![String::from("echo"), String::from("ok")];
        for role in [Role::Builder, Role::Verifier, Role::Reviewer, Role::SpecAuthor, Role::SpecReviewer] {
            let Ok(inv) = build_container_invocation(root, role, ContainerEngine::Docker, &cmd) else {
                panic!("container invocation should succeed");
            };
            let unique: std::collections::BTreeSet<&str> =
                inv.mounts.iter().map(|mount| mount.host_rel.as_str()).collect();
            assert_eq!(unique.len(), inv.mounts.len(), "duplicate mount point for {role:?}: {:?}", inv.mounts);
        }
    }
}
