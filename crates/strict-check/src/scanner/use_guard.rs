use proc_macro2::Ident;
use syn::UseTree;

use super::{FileScanner, ident_name};

pub(super) fn check_forbidden_use_alias(scanner: &mut FileScanner<'_>, root_tree: &UseTree) {
    let mut stack = vec![(String::new(), root_tree)];
    while let Some((prefix, tree)) = stack.pop() {
        step_use_tree(scanner, &prefix, tree, &mut stack);
    }
}

fn step_use_tree<'a>(
    scanner: &mut FileScanner<'_>,
    prefix: &str,
    tree: &'a UseTree,
    stack: &mut Vec<(String, &'a UseTree)>,
) {
    match tree {
        UseTree::Path(use_path) => {
            let seg = ident_name(&use_path.ident);
            let next_prefix = if prefix.is_empty() {
                seg
            } else {
                format!("{prefix}::{seg}")
            };
            stack.push((next_prefix, &use_path.tree));
        }
        UseTree::Group(use_group) => {
            stack.extend(use_group.items.iter().map(|item| (prefix.to_owned(), item)));
        }
        UseTree::Rename(use_rename) => {
            emit_forbidden_use_alias(scanner, prefix, &use_rename.ident);
        }
        UseTree::Name(use_name) => {
            if scanner.is_in_src && is_mutants_prefix(prefix) && ident_name(&use_name.ident) == "skip"
            {
                scanner.emit(
                    "SR-S-MUTANTS-SKIP",
                    use_name.ident.span(),
                    "importing `mutants::skip` is forbidden in src/",
                    "remove the mutants::skip import",
                );
            }
        }
        UseTree::Glob(glob) => {
            if scanner.is_in_src && is_mutants_prefix(prefix) {
                scanner.emit(
                    "SR-S-MUTANTS-SKIP",
                    glob.star_token.span,
                    "glob importing `mutants::*` is forbidden in src/",
                    "remove the mutants glob import",
                );
            }
        }
    }
}

fn emit_forbidden_use_alias(scanner: &mut FileScanner<'_>, prefix: &str, ident: &Ident) {
    let ident_str = ident_name(ident);
    let unprotected_src =
        scanner.is_in_src && !super::tests_guard::is_protected_test_file(&scanner.member_rel_path);
    let (rule_id, msg) = match ident_str.as_str() {
        "include" => ("SR-S-PARSE", "aliasing `include` macro is forbidden"),
        "asm" | "global_asm" | "naked_asm" => {
            ("SR-S-NAKED", "aliasing inline assembly macro is forbidden")
        }
        "allow" => ("SR-S-ALLOW", "aliasing `allow` attribute is forbidden"),
        "warn" => ("SR-S-WARN", "aliasing `warn` attribute is forbidden"),
        "expect" => ("SR-S-EXPECT", "aliasing `expect` attribute is forbidden"),
        "test" if unprotected_src => {
            ("SR-T-NAMES", "aliasing `test` attribute is forbidden in unprotected src/")
        }
        "mutants" | "cargo_mutants" if scanner.is_in_src => {
            ("SR-S-MUTANTS-SKIP", "aliasing `mutants` crate is forbidden in src/")
        }
        "self" if scanner.is_in_src && is_mutants_prefix(prefix) => {
            ("SR-S-MUTANTS-SKIP", "aliasing `mutants` via `self as` is forbidden in src/")
        }
        "skip" if scanner.is_in_src && is_mutants_prefix(prefix) => {
            ("SR-S-MUTANTS-SKIP", "aliasing `mutants::skip` is forbidden in src/")
        }
        _ => return,
    };
    scanner.emit(rule_id, ident.span(), msg, "remove the alias import");
}

fn is_mutants_prefix(prefix: &str) -> bool {
    prefix == "mutants"
        || prefix.ends_with("::mutants")
        || prefix == "cargo_mutants"
        || prefix.ends_with("::cargo_mutants")
}
