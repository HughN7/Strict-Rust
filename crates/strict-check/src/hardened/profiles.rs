use std::fs;
use std::path::Path;

use crate::output::Finding;

pub(super) fn collect_cfg_attr_mod_paths(
    root_tokens: &proc_macro2::TokenStream,
    out: &mut Vec<super::IncludedTarget>,
) {
    let mut stack = vec![root_tokens.clone()];
    while let Some(tokens) = stack.pop() {
        let Ok(metas) = syn::parse::Parser::parse2(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            tokens,
        ) else {
            continue;
        };
        for meta in metas.into_iter().skip(1) {
            step_cfg_attr_meta(meta, &mut stack, out);
        }
    }
}

fn step_cfg_attr_meta(
    meta: syn::Meta,
    stack: &mut Vec<proc_macro2::TokenStream>,
    out: &mut Vec<super::IncludedTarget>,
) {
    if let syn::Meta::NameValue(ref nv) = meta
        && super::path_segments_string(&nv.path) == "path"
        && let syn::Expr::Lit(ref expr_lit) = nv.value
        && let syn::Lit::Str(ref lit_str) = expr_lit.lit
    {
        out.push(super::IncludedTarget {
            rel_path: std::path::PathBuf::from(lit_str.value()),
            is_mod_path: true,
            blocked_by_cfg: true,
        });
    } else if let syn::Meta::List(inner) = meta
        && super::path_segments_string(&inner.path) == "cfg_attr"
    {
        stack.push(inner.tokens);
    }
}

pub(super) fn validate_release_profiles(root: &Path, findings: &mut Vec<Finding>) {
    validate_profiles_in_file(root, "Cargo.toml", findings);
    validate_profiles_in_file(root, ".cargo/config.toml", findings);
    validate_profiles_in_file(root, ".cargo/config", findings);
    validate_cargo_config_rustflags(root, ".cargo/config.toml", findings);
    validate_cargo_config_rustflags(root, ".cargo/config", findings);
}

fn validate_profiles_in_file(root: &Path, rel_file: &str, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join(rel_file)) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let Some(profile) = parsed.get("profile").and_then(toml::Value::as_table) else {
        return;
    };
    for section in ["release", "bench"] {
        let Some(tbl) = profile.get(section).and_then(toml::Value::as_table) else {
            continue;
        };
        check_single_release_profile(rel_file, section, tbl, findings);
        check_profile_overrides(rel_file, section, tbl, findings);
    }
}

fn check_profile_overrides(
    rel_file: &str,
    section: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    if let Some(inherits) = tbl.get("inherits").and_then(toml::Value::as_str)
        && matches!(inherits, "dev" | "test")
    {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] inherits `{inherits}`, which disables release optimizations for `no-panic`"),
                "remove `inherits = \"dev\"`/`\"test\"` from [profile.release]/[profile.bench]",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    if let Some(build_ov) = tbl.get("build-override").and_then(toml::Value::as_table) {
        check_single_release_profile(rel_file, &format!("{section}.build-override"), build_ov, findings);
    }
    let Some(pkgs) = tbl.get("package").and_then(toml::Value::as_table) else {
        return;
    };
    for (pkg_name, spec) in pkgs {
        if let Some(pkg_tbl) = spec.as_table() {
            check_single_release_profile(
                rel_file,
                &format!("{section}.package.{pkg_name}"),
                pkg_tbl,
                findings,
            );
        }
    }
}

fn validate_cargo_config_rustflags(root: &Path, rel_file: &str, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(root.join(rel_file)) else {
        return;
    };
    let Ok(parsed) = toml::from_str::<toml::Value>(&content) else {
        return;
    };
    let mut flag_lists = Vec::new();
    if let Some(rf) = parsed.get("build").and_then(|tbl| tbl.get("rustflags")) {
        flag_lists.push(rf);
    }
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        flag_lists.extend(targets.values().filter_map(|cfg| cfg.get("rustflags")));
    }
    for val in flag_lists {
        let joined = match val {
            toml::Value::String(text) => text.clone(),
            toml::Value::Array(items) => items
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            toml::Value::Integer(_)
            | toml::Value::Float(_)
            | toml::Value::Boolean(_)
            | toml::Value::Datetime(_)
            | toml::Value::Table(_) => continue,
        };
        if rustflags_weakens_no_panic(&joined) {
            findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("{rel_file} rustflags override weakens `no-panic` release guarantees: `{joined}`"),
                    "remove debug-assertions/opt-level=0/panic=abort overrides from cargo config rustflags",
                )
                .with_file(rel_file.to_owned()),
            );
        }
    }
    validate_cargo_config_env(rel_file, &parsed, findings);
}

fn rustflags_weakens_no_panic(joined: &str) -> bool {
    let tokens: Vec<&str> = joined.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let flag = raw
            .strip_prefix("-C")
            .or_else(|| raw.strip_prefix("--codegen="))
            .filter(|rest| !rest.is_empty())
            .or_else(|| {
                let prev = idx.checked_sub(1).and_then(|pos| tokens.get(pos))?;
                (*prev == "-C" || *prev == "--codegen").then_some(*raw)
            })
            .unwrap_or(*raw);
        let lower = flag.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "opt-level=0"
                | "panic=abort"
                | "debug-assertions"
                | "debug-assertions=yes"
                | "debug-assertions=true"
                | "debug-assertions=y"
                | "debug-assertions=1"
                | "debug-assertions=on"
        ) {
            return true;
        }
    }
    false
}

fn check_single_release_profile(
    rel_file: &str,
    section: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    findings: &mut Vec<Finding>,
) {
    if tbl.get("panic").and_then(toml::Value::as_str) == Some("abort") {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `panic = \"abort\"`, which disables `no-panic` linker verification"),
                "remove `panic = \"abort\"` or set `panic = \"unwind\"` for release/bench profiles",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    let opt_is_zero = match tbl.get("opt-level") {
        Some(toml::Value::Integer(0)) => true,
        Some(toml::Value::String(val)) if val == "0" => true,
        _ => false,
    };
    if opt_is_zero {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `opt-level = 0`, which breaks `no-panic` dead-code elimination"),
                "use release optimizations (`opt-level >= 1` or default) for `no-panic`",
            )
            .with_file(rel_file.to_owned()),
        );
    }
    if tbl.get("debug-assertions").and_then(toml::Value::as_bool) == Some(true) {
        findings.push(
            Finding::error(
                "SR-H-NO-PANIC",
                format!("[profile.{section}] sets `debug-assertions = true`, which can hide release-only panic behavior"),
                "remove `debug-assertions = true` from [profile.release] / [profile.bench]",
            )
            .with_file(rel_file.to_owned()),
        );
    }
}

fn validate_cargo_config_env(rel_file: &str, parsed: &toml::Value, findings: &mut Vec<Finding>) {
    let Some(env_tbl) = parsed.get("env").and_then(toml::Value::as_table) else {
        return;
    };
    for key in env_tbl.keys() {
        let upper = key.to_ascii_uppercase();
        if is_forbidden_no_panic_env_key(&upper) {
            findings.push(
                Finding::error(
                    "SR-H-NO-PANIC",
                    format!("{rel_file} [env] sets `{key}`, which can override `no-panic` release flags or profiles"),
                    "remove rustflags and release/bench profile overrides from cargo config [env]",
                )
                .with_file(rel_file.to_owned()),
            );
        }
    }
}

fn is_forbidden_no_panic_env_key(upper: &str) -> bool {
    if matches!(
        upper,
        "RUSTFLAGS" | "CARGO_ENCODED_RUSTFLAGS" | "CARGO_BUILD_RUSTFLAGS"
    ) {
        return true;
    }
    if upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUSTFLAGS") {
        return true;
    }
    let rest = upper
        .strip_prefix("CARGO_PROFILE_RELEASE_")
        .or_else(|| upper.strip_prefix("CARGO_PROFILE_BENCH_"));
    rest.is_some_and(|suffix| {
        matches!(
            suffix,
            "OPT_LEVEL" | "DEBUG_ASSERTIONS" | "PANIC" | "INHERITS" | "LTO"
        ) || suffix.starts_with("PACKAGE_")
            || suffix.starts_with("BUILD_OVERRIDE_")
    })
}
