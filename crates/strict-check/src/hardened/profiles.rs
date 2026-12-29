use std::fs;
use std::path::Path;

use crate::output::Finding;

pub(crate) fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    if let Some(attrs) = expr_compound_attrs(expr) {
        return attrs;
    }
    expr_value_attrs(expr)
}

fn expr_compound_attrs(expr: &syn::Expr) -> Option<&[syn::Attribute]> {
    if let syn::Expr::Block(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::If(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Match(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Loop(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::While(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::ForLoop(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Unsafe(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Async(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Const(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::TryBlock(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Closure(node) = expr {
        Some(&node.attrs)
    } else if let syn::Expr::Macro(node) = expr {
        Some(&node.attrs)
    } else {
        None
    }
}

fn expr_value_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    if let syn::Expr::Call(node) = expr {
        &node.attrs
    } else if let syn::Expr::MethodCall(node) = expr {
        &node.attrs
    } else if let syn::Expr::Array(node) = expr {
        &node.attrs
    } else if let syn::Expr::Tuple(node) = expr {
        &node.attrs
    } else if let syn::Expr::Struct(node) = expr {
        &node.attrs
    } else if let syn::Expr::Paren(node) = expr {
        &node.attrs
    } else if let syn::Expr::Group(node) = expr {
        &node.attrs
    } else if let syn::Expr::Cast(node) = expr {
        &node.attrs
    } else if let syn::Expr::Reference(node) = expr {
        &node.attrs
    } else if let syn::Expr::RawAddr(node) = expr {
        &node.attrs
    } else if let syn::Expr::Lit(node) = expr {
        &node.attrs
    } else if let syn::Expr::Path(node) = expr {
        &node.attrs
    } else {
        expr_op_attrs(expr)
    }
}

fn expr_op_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    if let syn::Expr::Return(node) = expr {
        &node.attrs
    } else if let syn::Expr::Break(node) = expr {
        &node.attrs
    } else if let syn::Expr::Yield(node) = expr {
        &node.attrs
    } else if let syn::Expr::Assign(node) = expr {
        &node.attrs
    } else if let syn::Expr::Binary(node) = expr {
        &node.attrs
    } else if let syn::Expr::Unary(node) = expr {
        &node.attrs
    } else if let syn::Expr::Field(node) = expr {
        &node.attrs
    } else if let syn::Expr::Index(node) = expr {
        &node.attrs
    } else if let syn::Expr::Range(node) = expr {
        &node.attrs
    } else if let syn::Expr::Repeat(node) = expr {
        &node.attrs
    } else if let syn::Expr::Try(node) = expr {
        &node.attrs
    } else if let syn::Expr::Await(node) = expr {
        &node.attrs
    } else if let syn::Expr::Let(node) = expr {
        &node.attrs
    } else {
        &[]
    }
}

pub(super) fn has_non_test_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = super::path_segments_string(attr.path());
        path == "cfg_attr"
            || (path == "cfg" && !super::has_cfg_test_attr(std::slice::from_ref(attr)))
    })
}

pub(super) fn collect_attr_included_targets(
    attrs: &[syn::Attribute],
    cfg_blocked: bool,
    out: &mut Vec<super::IncludedTarget>,
) {
    for attr in attrs {
        if let syn::Meta::NameValue(nv) = &attr.meta
            && super::path_segments_string(&nv.path) == "path"
            && let syn::Expr::Lit(expr_lit) = &nv.value
            && let syn::Lit::Str(lit_str) = &expr_lit.lit
        {
            out.push(super::IncludedTarget {
                rel_path: std::path::PathBuf::from(lit_str.value()),
                is_mod_path: true,
                blocked_by_cfg: cfg_blocked,
            });
        } else if let syn::Meta::List(list) = &attr.meta
            && super::path_segments_string(&list.path) == "cfg_attr"
        {
            collect_cfg_attr_mod_paths(&list.tokens, out);
        }
    }
}

pub(super) fn collect_macro_include_target(
    mac: &syn::Macro,
    cfg_blocked: bool,
    out: &mut Vec<super::IncludedTarget>,
) {
    let Some(last) = mac.path.segments.last().map(|seg| {
        let raw = seg.ident.to_string();
        raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
    }) else {
        return;
    };
    if last == "include"
        && let Ok(lit) = syn::parse2::<syn::LitStr>(mac.tokens.clone())
    {
        out.push(super::IncludedTarget {
            rel_path: std::path::PathBuf::from(lit.value()),
            is_mod_path: false,
            blocked_by_cfg: cfg_blocked,
        });
    }
}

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
            .or_else(|| raw.strip_prefix("--cfg="))
            .filter(|rest| !rest.is_empty())
            .or_else(|| {
                let prev = idx.checked_sub(1).and_then(|pos| tokens.get(pos))?;
                (*prev == "-C" || *prev == "--codegen" || *prev == "--cfg").then_some(*raw)
            })
            .unwrap_or(*raw);
        let lower = flag.to_ascii_lowercase();
        let normalized = match lower.split_once('=') {
            Some((key, val)) => format!("{}={val}", key.replace('_', "-")),
            None => lower.replace('_', "-"),
        };
        if matches!(
            normalized.as_str(),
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
