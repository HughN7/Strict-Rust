use proc_macro2::{Span, TokenStream};
use syn::punctuated::Punctuated;
use syn::{Lit, Meta, Token};

use crate::config::{Waiver, is_unexpired};
use crate::output::Finding;

pub(crate) struct ExpectContext<'a> {
    pub rel_path: &'a str,
    pub waivers: &'a [Waiver],
    pub today_ymd: &'a str,
    pub is_inner: bool,
    pub is_external_mod: bool,
    pub findings: &'a mut Vec<Finding>,
}

pub(crate) fn check_expect_attr(ctx: &mut ExpectContext<'_>, span: Span, tokens: &TokenStream) {
    if emit_disallowed_expect_scope(ctx, span) {
        return;
    }
    let parsed = syn::parse::Parser::parse2(
        Punctuated::<Meta, Token![,]>::parse_terminated,
        tokens.clone(),
    );
    let Ok(items) = parsed else {
        emit_expect_error(
            ctx,
            span,
            "unparseable #[expect(...)] attribute is forbidden",
            "remove #[expect(...)] or use a valid human-issued waiver ID in strict-rust.waivers.toml",
        );
        return;
    };

    let (lints, reason) = match parse_expect_args(items) {
        Ok(parsed_args) => parsed_args,
        Err(message) => {
            emit_expect_error(
                ctx,
                span,
                message,
                "remove #[expect(...)] or reference a single waiver ID with reason = \"SR-W-...\"",
            );
            return;
        }
    };

    let Some(waiver_id) = reason else {
        emit_expect_error(
            ctx,
            span,
            "#[expect(...)] without a valid waiver reason is forbidden",
            "fix the lint violation or obtain a waiver in strict-rust.waivers.toml",
        );
        return;
    };

    if lints.is_empty() {
        emit_expect_error(
            ctx,
            span,
            "#[expect(...)] does not name a lint",
            "remove #[expect(...)]",
        );
        return;
    }

    for lint in lints {
        verify_expect_waiver(ctx, span, &waiver_id, &lint);
    }
}

fn emit_disallowed_expect_scope(ctx: &mut ExpectContext<'_>, span: Span) -> bool {
    if ctx.is_inner {
        emit_expect_error(
            ctx,
            span,
            "inner `#![expect(...)]` attribute is forbidden because it widens a single-file waiver to child modules",
            "use an outer `#[expect(...)]` attribute on the specific item covered by the waiver",
        );
        return true;
    }
    if ctx.is_external_mod {
        emit_expect_error(
            ctx,
            span,
            "outer `#[expect(...)]` on an out-of-line `mod` declaration is forbidden because it widens a single-file waiver to child module files",
            "place `#[expect(...)]` on the specific item inside the waived file",
        );
        return true;
    }
    false
}

fn parse_expect_args(
    items: Punctuated<Meta, Token![,]>,
) -> Result<(Vec<String>, Option<String>), &'static str> {
    let mut lints = Vec::new();
    let mut reason: Option<String> = None;

    for item in items {
        if let Meta::Path(path) = item {
            lints.push(crate::scanner::path_to_string(&path));
            continue;
        }
        let Meta::NameValue(name_value) = item else {
            return Err("#[expect(...)] contains unsupported syntax");
        };
        if crate::scanner::path_to_string(&name_value.path) != "reason" {
            return Err("#[expect(...)] contains unsupported syntax");
        }
        if let syn::Expr::Lit(expr_lit) = name_value.value
            && let Lit::Str(lit_str) = expr_lit.lit
        {
            reason = Some(lit_str.value());
        }
    }

    Ok((lints, reason))
}

fn verify_expect_waiver(ctx: &mut ExpectContext<'_>, span: Span, waiver_id: &str, lint: &str) {
    let Some(waiver) = ctx.waivers.iter().find(|entry| entry.id == waiver_id) else {
        emit_expect_error(
            ctx,
            span,
            format!(
                "#[expect({lint}, reason = \"{waiver_id}\")] references an unregistered waiver"
            ),
            "fix the lint violation or ask the human to add the waiver to strict-rust.waivers.toml",
        );
        return;
    };

    let waiver_file = waiver.file.replace('\\', "/");
    if waiver_file != ctx.rel_path || waiver.lint != lint {
        emit_expect_error(
            ctx,
            span,
            format!(
                "waiver `{waiver_id}` does not match file `{}` and lint `{lint}`",
                ctx.rel_path
            ),
            "ensure the waiver file and lint match exactly, or fix the lint violation",
        );
        return;
    }

    if !is_unexpired(&waiver.expires, ctx.today_ymd) {
        emit_expect_error(
            ctx,
            span,
            format!(
                "waiver `{waiver_id}` expired on `{}` (today is `{}`)",
                waiver.expires, ctx.today_ymd
            ),
            "fix the lint violation or ask the human to renew the waiver",
        );
    }
}

fn emit_expect_error(
    ctx: &mut ExpectContext<'_>,
    span: Span,
    message: impl Into<String>,
    fix_hint: &str,
) {
    let (line, col) = crate::scanner::span_pos(span);
    ctx.findings.push(
        Finding::error("SR-S-EXPECT", message, fix_hint)
            .with_file(ctx.rel_path)
            .with_span(line, col),
    );
}
