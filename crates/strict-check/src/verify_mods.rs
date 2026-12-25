use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{TokenStream, TokenTree};
use syn::Item;

use crate::config::{LockFile, discover_workspace_members, normalize_rel_path};
use crate::output::Finding;

pub(crate) fn verify_locked_test_modules(
    root: &Path,
    lock_doc: &LockFile,
    findings: &mut Vec<Finding>,
) {
    let module_paths = collect_test_module_paths(root, lock_doc);
    for rel_path in module_paths {
        verify_parent_mod_for_tests(root, &rel_path, findings);
    }
}

fn collect_test_module_paths(root: &Path, lock_doc: &LockFile) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    for rel_path in lock_doc.files.keys() {
        let is_src_test_mod = (rel_path.starts_with("src/") || rel_path.contains("/src/"))
            && (rel_path.ends_with("/tests.rs")
                || rel_path.ends_with("/tests/mod.rs")
                || rel_path == "src/tests.rs"
                || rel_path == "src/tests/mod.rs");
        if is_src_test_mod {
            paths.insert(rel_path.clone());
        }
    }
    let Ok(members) = discover_workspace_members(root) else {
        return paths;
    };
    let candidates = members.iter().flat_map(|member| {
        [
            member.join("src").join("tests.rs"),
            member.join("src").join("tests").join("mod.rs"),
        ]
    });
    for candidate in candidates.filter(|path| path.is_file()) {
        if let Some(rel) = normalize_rel_path(root, &candidate) {
            paths.insert(rel);
        }
    }
    paths
}

fn verify_parent_mod_for_tests(root: &Path, rel_path: &str, findings: &mut Vec<Finding>) {
    let Some(parent_dir) = rel_path
        .strip_suffix("/tests/mod.rs")
        .or_else(|| rel_path.strip_suffix("/tests.rs"))
    else {
        return;
    };

    let candidate_rels: Vec<String> = if parent_dir.ends_with("/src") || parent_dir == "src" {
        vec![format!("{parent_dir}/lib.rs"), format!("{parent_dir}/main.rs")]
    } else {
        vec![format!("{parent_dir}/mod.rs"), format!("{parent_dir}.rs")]
    };
    let existing: Vec<String> = candidate_rels
        .into_iter()
        .filter(|rel| root.join(rel).is_file())
        .collect();
    if existing.is_empty() {
        findings.push(Finding::error("SR-T-NAMES", format!("test module `{rel_path}` has no parent module file in `{parent_dir}`"), "declare `#[cfg(test)] mod tests;` in the parent module or remove the disconnected tests file").with_file(rel_path));
        return;
    }

    let mut found_external = false;
    for parent_rel in &existing {
        let (ext, inline) = inspect_parent_module_file(root, parent_rel, findings);
        if ext {
            found_external = true;
        }
        if inline {
            findings.push(Finding::error("SR-T-NAMES", format!("parent module `{parent_rel}` defines an inline, redirected, or macro-generated `mod tests` block instead of plain `#[cfg(test)] mod tests;` for `{rel_path}`"), "replace it with plain `#[cfg(test)] mod tests;`").with_file(parent_rel));
        }
    }
    if !found_external {
        findings.push(Finding::error("SR-T-NAMES", format!("locked test module `{rel_path}` is disconnected (missing plain `#[cfg(test)] mod tests;` declaration)"), "restore `#[cfg(test)] mod tests;` in the parent module").with_file(rel_path));
    }
}

fn inspect_parent_module_file(
    root: &Path,
    parent_rel: &str,
    findings: &mut Vec<Finding>,
) -> (bool, bool) {
    let Ok(src) = fs::read_to_string(root.join(parent_rel)) else {
        findings.push(Finding::error("SR-T-NAMES", format!("failed to read parent module `{parent_rel}`"), "ensure the parent module file is readable").with_file(parent_rel));
        return (false, false);
    };
    let Ok(parsed) = syn::parse_file(&src) else {
        findings.push(Finding::error("SR-T-NAMES", format!("failed to parse parent module `{parent_rel}` while checking `mod tests;`"), "fix Rust syntax errors in the parent module").with_file(parent_rel));
        return (false, false);
    };

    let mut has_external = false;
    let mut has_inline = false;
    for item in &parsed.items {
        if let Item::Macro(item_macro) = item {
            has_inline |= macro_declares_tests_mod(&item_macro.mac.tokens);
            continue;
        }
        let Item::Mod(item_mod) = item else {
            continue;
        };
        if item_mod.ident != "tests" {
            continue;
        }
        if item_mod.content.is_none() && has_only_exact_cfg_test(&item_mod.attrs) {
            has_external = true;
        } else {
            has_inline = true;
        }
    }
    (has_external, has_inline)
}

fn has_only_exact_cfg_test(attrs: &[syn::Attribute]) -> bool {
    if attrs.len() != 1 {
        return false;
    }
    let Some(attr) = attrs.first() else {
        return false;
    };
    let syn::Meta::List(list) = &attr.meta else {
        return false;
    };
    if !list.path.is_ident("cfg") {
        return false;
    }
    syn::parse2::<syn::Ident>(list.tokens.clone()).is_ok_and(|pred| pred == "test")
}

fn macro_declares_tests_mod(tokens: &TokenStream) -> bool {
    let mut stack = vec![tokens.clone()];
    while let Some(stream) = stack.pop() {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        if stream_trees_declare_tests_mod(&trees, &mut stack) {
            return true;
        }
    }
    false
}

fn stream_trees_declare_tests_mod(trees: &[TokenTree], stack: &mut Vec<TokenStream>) -> bool {
    for (idx, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => stack.push(group.stream()),
            TokenTree::Ident(ident)
                if ident == "mod"
                    && matches!(
                        trees.get(idx.saturating_add(1)),
                        Some(TokenTree::Ident(name)) if name == "tests"
                    ) =>
            {
                return true;
            }
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn rejects_redirected_and_macro_generated_tests_mod() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("crates/app/src")).expect("mkdir");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .expect("root cargo");
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .expect("app cargo");
        fs::write(
            root.join("crates/app/src/tests.rs"),
            "#[test]\nfn real_test() {}\n",
        )
        .expect("tests.rs");
        fs::write(
            root.join("crates/app/src/lib.rs"),
            "#[cfg_attr(all(), path = \"fake.rs\")]\nmod tests;\nmacro_rules! mk { () => { mod tests {} }; }\nmk!();\n",
        )
        .expect("lib.rs");

        let mut files = BTreeMap::new();
        files.insert(String::from("crates/app/src/tests.rs"), String::from("00"));
        let lock_doc = LockFile {
            schema: 1,
            strict_check_version: String::from("0.1.0"),
            locked_at: String::from("2026-12-25"),
            review: String::from("review/2026-12-25-001.json"),
            files,
            tests: crate::config::LockedTests::default(),
            scenarios: crate::config::LockedScenarios::default(),
        };
        let mut findings = Vec::new();
        verify_locked_test_modules(root, &lock_doc, &mut findings);
        assert!(findings.iter().any(|finding| finding.rule == "SR-T-NAMES"));
    }
}
