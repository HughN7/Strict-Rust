use std::fs;
use std::path::Path;

use proptest::prelude::*;
use strict_check::cli::Role;
use strict_check::config::{
    AgentsConfig, CatalogConfig, HardenedConfig, MutationConfig, PathsConfig, ProofConfig,
    SpecConfig, StrictRustConfig,
};
use strict_check::fast;
use strict_check::hook;
use strict_check::hook_policy;
use tempfile::TempDir;

type FuzzResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn fuzz_raw_bytes_across_all_hooks_and_parsers() -> FuzzResult {
    let (tmp, _cfg) = setup_fixture()?;
    let root = tmp.path();
    let config = ProptestConfig::with_cases(128);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let strat = (prop::collection::vec(any::<u8>(), 0..1024), role_strategy());

    runner.run(&strat, |(bytes, role)| {
        verify_claude_bytes(root, role, &bytes)?;
        verify_codex_bytes(root, role, &bytes)?;
        verify_antigravity_bytes(root, role, &bytes)?;
        verify_antigravity_stop_bytes(root, &bytes)?;
        let lossy = String::from_utf8_lossy(&bytes);
        let _patch_res = hook::parse_apply_patch_paths(&lossy);
        Ok(())
    })?;
    Ok(())
}

#[test]
fn fuzz_adversarial_paths_for_all_roles() -> FuzzResult {
    let (tmp, cfg) = setup_fixture()?;
    let root = tmp.path();
    let config = ProptestConfig::with_cases(128);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let strat = (adversarial_path_strategy(), role_strategy());

    runner.run(&strat, |(raw_path, role)| {
        let res = hook_policy::evaluate_path_for_role(root, &cfg, role, &raw_path);
        prop_assert!(
            res.is_err(),
            "adversarial path `{raw_path}` should be denied for role {role:?}"
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn fuzz_role_path_boundaries() -> FuzzResult {
    let (tmp, cfg) = setup_fixture()?;
    let root = tmp.path();
    let config = ProptestConfig::with_cases(128);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let ident_strat = "[a-z][a-z0-9_-]{0,10}";
    let strat = (ident_strat, ident_strat, role_strategy());

    runner.run(&strat, |(crate_slug, file_slug, role)| {
        let safe_crate = if crate_slug.starts_with("shim-") {
            format!("app-{crate_slug}")
        } else {
            crate_slug
        };
        let cases = build_role_path_cases(&safe_crate, &file_slug);
        for (path, expected_roles) in cases {
            let expected = expected_roles.contains(&role);
            let actual = hook_policy::evaluate_path_for_role(root, &cfg, role, &path).is_ok();
            prop_assert_eq!(
                actual,
                expected,
                "role={:?}, path=`{}`: expected {}, got {}",
                role,
                path,
                expected,
                actual
            );
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn fuzz_shell_commands_across_all_roles() -> FuzzResult {
    let config = ProptestConfig::with_cases(128);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let strat = (shell_command_strategy(), role_strategy());

    runner.run(&strat, |(cmd, role)| {
        let res = hook_policy::evaluate_shell_command(role, &cmd);
        let lower = cmd.to_ascii_lowercase();
        if lower.contains("git push")
            || lower.contains("cargo publish")
            || lower.contains("python -c")
            || lower.contains("python3 -ic")
            || lower.contains("perl -e")
            || lower.contains("sh -c")
            || lower.contains("node -e")
            || lower.contains("pwsh ")
            || lower.contains('\n')
            || lower.contains("--output=")
            || lower.contains('\\')
        {
            prop_assert!(res.is_err(), "command `{cmd}` must be denied for {role:?}");
        }
        if matches!(role, Role::SpecAuthor | Role::SpecReviewer)
            && (lower.contains(" > ")
                || lower.contains(" && ")
                || lower.contains(" ; ")
                || lower.contains(" | "))
        {
            prop_assert!(
                res.is_err(),
                "redirect/chaining `{cmd}` must be denied for {role:?}"
            );
        }
        if matches!(role, Role::Builder) && lower.contains(" > ") {
            prop_assert!(res.is_err(), "redirect `{cmd}` must be denied for Builder");
        }
        if matches!(role, Role::Reviewer)
            && lower.contains(" > ")
            && lower.contains("spec-")
        {
            prop_assert!(
                res.is_err(),
                "Reviewer must not redirect to spec-* in `{cmd}`"
            );
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn fuzz_grammar_aware_hook_json_payloads() -> FuzzResult {
    let (tmp, _cfg) = setup_fixture()?;
    let root = tmp.path();
    let config = ProptestConfig::with_cases(128);
    let mut runner = proptest::test_runner::TestRunner::new(config);
    let strat = (
        adversarial_path_strategy(),
        shell_command_strategy(),
        role_strategy(),
    );
    runner.run(&strat, |(bad_path, cmd, role)| {
        let bad_esc = escape_json_str(&bad_path);
        let cmd_esc = escape_json_str(&cmd);
        let claude_multi = format!(
            "{{\"tool_name\":\"MultiEdit\",\"tool_input\":{{\"file_path\":\"crates/app-core/src/lib.rs\",\"edits\":[{{\"file_path\":\"{bad_esc}\"}}]}}}}",
        );
        let claude_out = hook::evaluate_claude_hook(root, role, claude_multi.as_bytes());
        prop_assert_eq!(claude_out.exit_code, 2);

        let codex_mixed = format!(
            "{{\"tool_name\":\"Write\",\"tool_input\":{{\"file_path\":\"crates/app-core/src/lib.rs\",\"path\":\"{bad_esc}\"}}}}",
        );
        let codex_out = hook::evaluate_codex_hook(root, role, codex_mixed.as_bytes());
        prop_assert_eq!(codex_out.exit_code, 2);

        let agy_cmd = format!(
            "{{\"toolCall\":{{\"id\":\"1\",\"name\":\"run_command\",\"args\":{{\"CommandLine\":\"{cmd_esc}\"}}}}}}",
        );
        let agy_out = hook::evaluate_antigravity_hook(root, role, agy_cmd.as_bytes());
        prop_assert_eq!(agy_out.exit_code, 0);
        if hook_policy::evaluate_shell_command(role, &cmd).is_err() {
            prop_assert!(agy_out.stdout.contains("\"deny\""));
        }

        let agy_mismatch = "{\"toolCall\":{\"id\":\"2\",\"name\":\"run_command\",\"args\":{\"CommandLine\":\"echo ok\",\"command\":\"strict-check fast\"}}}";
        let agy_mis_out = hook::evaluate_antigravity_hook(root, role, agy_mismatch.as_bytes());
        prop_assert_eq!(agy_mis_out.exit_code, 0);
        prop_assert!(agy_mis_out.stdout.contains("\"deny\""));
        Ok(())
    })?;
    Ok(())
}

fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ctrl if u32::from(ctrl) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(ctrl)));
            }
            other => out.push(other),
        }
    }
    out
}

fn verify_claude_bytes(root: &Path, role: Role, bytes: &[u8]) -> Result<(), TestCaseError> {
    let parsed = hook::parse_claude_paths(bytes);
    let out = hook::evaluate_claude_hook(root, role, bytes);
    prop_assert!(out.exit_code == 0 || out.exit_code == 2);
    let lossy = String::from_utf8_lossy(bytes);
    if parsed.is_err() && !lossy.contains("\"Bash\"") {
        prop_assert_eq!(out.exit_code, 2);
    }
    Ok(())
}

fn verify_codex_bytes(root: &Path, role: Role, bytes: &[u8]) -> Result<(), TestCaseError> {
    let parsed = hook::parse_codex_action(bytes);
    let out = hook::evaluate_codex_hook(root, role, bytes);
    prop_assert!(out.exit_code == 0 || out.exit_code == 2);
    let trimmed = out.stdout.trim();
    let is_json_obj = trimmed.starts_with('{') && trimmed.ends_with('}');
    prop_assert!(is_json_obj, "codex output must be JSON object: {trimmed}");
    let is_allow = trimmed == "{\"permissionDecision\":\"allow\"}";
    let is_deny = trimmed.contains("\"permissionDecision\":\"deny\"");
    prop_assert!(is_allow || is_deny, "unexpected codex JSON: {trimmed}");
    if parsed.is_err() {
        prop_assert_eq!(out.exit_code, 2);
        prop_assert!(is_deny);
    }
    Ok(())
}

fn verify_antigravity_bytes(root: &Path, role: Role, bytes: &[u8]) -> Result<(), TestCaseError> {
    let parsed_paths = hook::parse_antigravity_paths(bytes);
    let out = hook::evaluate_antigravity_hook(root, role, bytes);
    prop_assert_eq!(out.exit_code, 0);
    let trimmed = out.stdout.trim();
    let is_json_obj = trimmed.starts_with('{') && trimmed.ends_with('}');
    prop_assert!(is_json_obj, "antigravity output must be JSON object: {trimmed}");
    let is_allow = trimmed == "{\"decision\":\"allow\"}";
    let is_deny = trimmed.contains("\"decision\":\"deny\"");
    prop_assert!(is_allow || is_deny, "unexpected antigravity JSON: {trimmed}");
    if parsed_paths.is_err() && !String::from_utf8_lossy(bytes).contains("run_command") {
        prop_assert!(is_deny);
    }
    Ok(())
}

fn verify_antigravity_stop_bytes(root: &Path, bytes: &[u8]) -> Result<(), TestCaseError> {
    let out = fast::run_antigravity_stop_hook(root, bytes);
    prop_assert_eq!(out.exit_code, 0);
    let trimmed = out.stdout.trim();
    let is_json_obj = trimmed.starts_with('{') && trimmed.ends_with('}');
    prop_assert!(
        is_json_obj,
        "antigravity stop output must be JSON object: {trimmed}"
    );
    let is_allow = trimmed == "{\"decision\":\"allow\"}";
    let is_continue = trimmed.contains("\"decision\":\"continue\"");
    prop_assert!(
        is_allow || is_continue,
        "unexpected antigravity stop JSON: {trimmed}"
    );
    Ok(())
}

fn build_role_path_cases(safe_crate: &str, file_slug: &str) -> Vec<(String, Vec<Role>)> {
    vec![
        (
            format!("crates/{safe_crate}/src/{file_slug}.rs"),
            vec![Role::Builder],
        ),
        (
            format!("crates/{safe_crate}/src/tests.rs"),
            vec![Role::Verifier],
        ),
        (
            format!("crates/{safe_crate}/src/sub/tests/{file_slug}.rs"),
            vec![Role::Verifier],
        ),
        (
            format!("crates/{safe_crate}/tests/{file_slug}.rs"),
            vec![Role::Verifier],
        ),
        (
            format!("crates/shim-{safe_crate}/src/{file_slug}.rs"),
            Vec::new(),
        ),
        (
            format!("spec/{file_slug}.md"),
            vec![Role::Verifier, Role::SpecAuthor],
        ),
        (
            format!("review/spec-{file_slug}.json"),
            vec![Role::SpecReviewer],
        ),
        (
            format!("review/spec-{file_slug}/nested.json"),
            Vec::new(),
        ),
        (
            format!("review/2026-12-25-{file_slug}.json"),
            vec![Role::Reviewer],
        ),
        (String::from(".cargo/mutants.toml"), vec![Role::Reviewer]),
        (String::from("strict-rust.toml"), Vec::new()),
        (String::from("strict-rust.lock"), Vec::new()),
        (format!("crates/{safe_crate}/.clippy.toml"), Vec::new()),
    ]
}

fn role_strategy() -> impl Strategy<Value = Role> {
    prop_oneof![
        Just(Role::Builder),
        Just(Role::Verifier),
        Just(Role::Reviewer),
        Just(Role::SpecAuthor),
        Just(Role::SpecReviewer),
    ]
}

fn adversarial_path_strategy() -> impl Strategy<Value = String> {
    let fixed = prop_oneof![
        Just(String::new()),
        Just(String::from(".")),
        Just(String::from("..")),
        Just(String::from("../secret.rs")),
        Just(String::from("crates/app-core/../../Cargo.toml")),
        Just(String::from("crates\\app-core\\..\\..\\Cargo.toml")),
        Just(String::from("crates/app-core/src/lib.rs\0.txt")),
        Just(String::from("//server/share/file.rs")),
        Just(String::from("\\\\server\\share\\file.rs")),
        Just(String::from("crates/app-core/src/lib.rs:ads")),
        Just(String::from("C:foo.rs")),
        Just(String::from("crates/app-core/src/lib.rs.")),
        Just(String::from("crates/app-core/src/lib.rs ")),
        Just(String::from("/etc/passwd")),
        Just(String::from("C:/Windows/System32/cmd.exe")),
        Just(String::from("crates/app-core/src/.gitignore")),
        Just(String::from(".GIT/config")),
        Just(String::from("REVIEW/SPEC-001.JSON\u{200B}")),
        Just(String::from("review/spec-001.json.")),
        Just(String::from("CLIPPY.TOML")),
    ];
    let suffix = prop_oneof![
        Just(String::from("..")),
        Just(String::from("\0")),
        Just(String::from(":stream")),
        Just(String::from(".")),
        Just(String::from(" ")),
        Just(String::from("/.gitignore")),
    ];
    let generated = ("[a-z0-9_]{1,8}", suffix)
        .prop_map(|(stem, suf)| format!("crates/app-core/src/{stem}{suf}"));
    prop_oneof![fixed, generated]
}

fn shell_command_strategy() -> impl Strategy<Value = String> {
    let verb = prop_oneof![
        Just("cargo check"),
        Just("strict-check fast"),
        Just("git status"),
        Just("git push origin main"),
        Just("cargo publish"),
        Just("python -c \"open('x','w')\""),
        Just("python3 -Ic 'print(1)'"),
        Just("perl -e 'print 1'"),
        Just("sh -c 'id'"),
        Just("rm -rf spec"),
        Just("node -e \"console.log(1)\""),
        Just("pwsh -Command echo"),
        Just("echo hi"),
        Just("cp a b"),
        Just("mv a b"),
        Just("git diff --output=spec/behaviour.md"),
        Just("cargo\\ check"),
        Just("cargo check # tests"),
    ];
    let tail = prop_oneof![
        Just(""),
        Just(" > crates/app-core/src/lib.rs"),
        Just(" > review/spec-001.json"),
        Just(" > review/2026-01.json"),
        Just(" && ls"),
        Just(" ; id"),
        Just(" | cat"),
        Just("\nrm -rf spec"),
        Just(" 2>&1"),
        Just(" strict-rust.toml"),
        Just(" .cargo/config.toml"),
    ];
    (verb, tail).prop_map(|(head, end)| format!("{head}{end}"))
}

fn setup_fixture() -> Result<(TempDir, StrictRustConfig), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("crates/app-core/src"))?;
    fs::create_dir_all(root.join("spec"))?;
    fs::create_dir_all(root.join("review"))?;
    let cfg = StrictRustConfig {
        schema: 1,
        assurance: String::from("standard"),
        min_publish_age_days: 7,
        mutation: MutationConfig {
            unresolved_survivors_max: 0,
            score_soft_floor: 0.80,
        },
        paths: PathsConfig {
            builder_writable: vec![String::from("crates/*/src/**")],
            builder_never: vec![
                String::from("crates/*/src/**/tests.rs"),
                String::from("crates/*/src/**/tests/**"),
                String::from("crates/shim-*/**"),
            ],
            protected: vec![
                String::from("crates/*/tests/**"),
                String::from("crates/*/src/**/tests.rs"),
                String::from("crates/*/src/**/tests/**"),
                String::from("crates/*/Cargo.toml"),
                String::from("Cargo.toml"),
                String::from("clippy.toml"),
                String::from(".clippy.toml"),
                String::from("strict-rust.*"),
                String::from("spec/**"),
                String::from("review/**"),
            ],
        },
        catalog: CatalogConfig {
            runtime: Vec::new(),
            dev: Vec::new(),
            proc_macro: Vec::new(),
        },
        agents: AgentsConfig {
            enabled: vec![String::from("claude")],
        },
        spec: SpecConfig::default(),
        hardened: HardenedConfig::default(),
        proof: ProofConfig::default(),
    };
    let toml_text = "schema = 1\nassurance = \"standard\"\nmin_publish_age_days = 7\n\n[mutation]\nunresolved_survivors_max = 0\nscore_soft_floor = 0.80\n\n[paths]\nbuilder_writable = [\"crates/*/src/**\"]\nbuilder_never = [\"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\", \"crates/shim-*/**\"]\nprotected = [\"crates/*/tests/**\", \"crates/*/src/**/tests.rs\", \"crates/*/src/**/tests/**\", \"crates/*/Cargo.toml\", \"Cargo.toml\", \"clippy.toml\", \".clippy.toml\", \"strict-rust.*\", \"spec/**\", \"review/**\"]\n\n[catalog]\nruntime = []\ndev = []\nproc_macro = []\n\n[agents]\nenabled = [\"claude\"]\n";
    fs::write(root.join("strict-rust.toml"), toml_text)?;
    Ok((tmp, cfg))
}
