use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr};

use super::{is_const_false_cond, is_zero_duration_expr, is_zero_int_expr, path_segments_string};

pub(super) fn block_has_inner_cfg(block: &syn::Block) -> bool {
    struct CfgFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for CfgFinder {
        fn visit_attribute(&mut self, node: &'ast Attribute) {
            let path = path_segments_string(node.path());
            if path == "cfg"
                || path == "cfg_attr"
                || path.ends_with("::cfg")
                || path.ends_with("::cfg_attr")
            {
                self.found = true;
            }
            visit::visit_attribute(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if token_stream_has_any_ident(&node.tokens, &["cfg", "cfg_attr"]) {
                self.found = true;
            }
            visit::visit_macro(self, node);
        }
    }

    let mut finder = CfgFinder { found: false };
    finder.visit_block(block);
    finder.found
}

pub(super) fn block_has_bolero_runner(
    block: &syn::Block,
    imported_macros: &BTreeSet<String>,
) -> bool {
    struct RunnerFinder<'a> {
        imported: &'a BTreeSet<String>,
        found: bool,
    }

    impl<'ast> Visit<'ast> for RunnerFinder<'_> {
        fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}
        fn visit_item_fn(&mut self, _node: &'ast syn::ItemFn) {}
        fn visit_item_mod(&mut self, _node: &'ast syn::ItemMod) {}

        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let method = ident_unraw(&node.method);
            if matches!(method.as_str(), "for_each" | "run")
                && receiver_chains_from_bolero(&node.receiver, self.imported)
            {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }

    let mut finder = RunnerFinder {
        imported: imported_macros,
        found: false,
    };
    finder.visit_block(block);
    finder.found
}

fn receiver_chains_from_bolero(mut expr: &Expr, imported_macros: &BTreeSet<String>) -> bool {
    loop {
        if let Expr::MethodCall(call) = expr {
            expr = &call.receiver;
        } else if let Expr::Paren(paren) = expr {
            expr = &paren.expr;
        } else if let Expr::Group(group) = expr {
            expr = &group.expr;
        } else if let Expr::Macro(mac) = expr {
            return super::bolero_ast::is_bolero_macro(&mac.mac.path, imported_macros);
        } else {
            return false;
        }
    }
}

pub(super) fn block_has_zero_iters_or_if_false(block: &syn::Block) -> bool {
    struct SabotageFinder {
        found: bool,
    }

    impl<'ast> Visit<'ast> for SabotageFinder {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let method = ident_unraw(&node.method);
            if method == "with_iterations" && node.args.first().is_some_and(is_zero_int_expr) {
                self.found = true;
            }
            if method == "with_test_time" && node.args.first().is_some_and(is_zero_duration_expr) {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_return(&mut self, _node: &'ast syn::ExprReturn) {
            self.found = true;
        }

        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            if is_const_false_cond(&node.cond) {
                self.found = true;
            }
            visit::visit_expr_if(self, node);
        }

        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            if is_const_false_cond(&node.cond) {
                self.found = true;
            }
            visit::visit_expr_while(self, node);
        }

        fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
            if is_empty_range_expr(&node.expr) {
                self.found = true;
            }
            visit::visit_expr_for_loop(self, node);
        }

        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            if is_const_false_cond(&node.expr) {
                self.found = true;
            }
            visit::visit_expr_match(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if token_stream_has_any_ident(&node.tokens, &["return"]) {
                self.found = true;
            }
            visit::visit_macro(self, node);
        }
    }

    let mut finder = SabotageFinder { found: false };
    finder.visit_block(block);
    finder.found
}

fn is_empty_range_expr(expr: &Expr) -> bool {
    let Expr::Range(range) = expr else {
        return false;
    };
    let (Some(start), Some(end)) = (range.start.as_deref(), range.end.as_deref()) else {
        return false;
    };
    let (Some(sv), Some(ev)) = (super::eval_small_int(start), super::eval_small_int(end)) else {
        return false;
    };
    match range.limits {
        syn::RangeLimits::HalfOpen(_) => sv >= ev,
        syn::RangeLimits::Closed(_) => sv > ev,
    }
}

pub(super) fn collect_cfg_macro_names(syntax: &syn::File) -> BTreeSet<String> {
    struct MacroDefCollector {
        names: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for MacroDefCollector {
        fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
            if let Some(ident) = &node.ident
                && token_stream_has_any_ident(
                    &node.mac.tokens,
                    &[
                        "cfg",
                        "cfg_attr",
                        "debug_assert",
                        "debug_assert_eq",
                        "debug_assert_ne",
                    ],
                )
            {
                self.names.insert(ident_unraw(ident));
            }
            visit::visit_item_macro(self, node);
        }
    }
    let mut col = MacroDefCollector {
        names: BTreeSet::new(),
    };
    col.visit_file(syntax);
    col.names
}

pub(super) fn token_stream_has_any_ident(root: &TokenStream, needles: &[&str]) -> bool {
    let mut stack = vec![root.clone()];
    while let Some(stream) = stack.pop() {
        if stream_slice_has_ident(stream, needles, &mut stack) {
            return true;
        }
    }
    false
}

fn stream_slice_has_ident(
    stream: TokenStream,
    needles: &[&str],
    stack: &mut Vec<TokenStream>,
) -> bool {
    for tree in stream {
        match tree {
            TokenTree::Ident(ident) if needles.contains(&ident_unraw(&ident).as_str()) => {
                return true;
            }
            TokenTree::Group(group) => stack.push(group.stream()),
            TokenTree::Ident(_) | TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    false
}

pub(super) fn ident_unraw(ident: &proc_macro2::Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
}
