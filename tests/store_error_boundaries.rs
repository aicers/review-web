//! A syntax guard for direct store calls in GraphQL code. It complements the
//! full source audit: aliases and mixed input/store helpers still need review.
use std::path::Path;

use syn::visit::{self, Visit};
use syn::{Expr, ReturnType, Type};

#[derive(Default)]
struct Boundaries {
    graphql_result: bool,
    bare: Vec<String>,
}

fn graphql_result(output: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    let Type::Path(path) = ty.as_ref() else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "Result")
        && !path
            .path
            .segments
            .iter()
            .any(|segment| segment.ident == "anyhow")
}

fn store_receiver(expr: &Expr) -> bool {
    match expr {
        Expr::Path(path) => path.path.get_ident().is_some_and(|ident| {
            matches!(ident.to_string().as_str(), "store" | "db" | "map" | "table")
        }),
        Expr::MethodCall(call) => store_receiver(&call.receiver),
        Expr::Try(inner) => match inner.expr.as_ref() {
            Expr::Call(call) => match call.func.as_ref() {
                Expr::Path(path) => path
                    .path
                    .segments
                    .last()
                    .is_some_and(|part| part.ident == "get_store"),
                _ => false,
            },
            _ => false,
        },
        _ => false,
    }
}

impl<'ast> Visit<'ast> for Boundaries {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !item.attrs.iter().any(|attr| attr.path().is_ident("cfg")) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let old = self.graphql_result;
        self.graphql_result = graphql_result(&item.sig.output);
        visit::visit_item_fn(self, item);
        self.graphql_result = old;
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        let old = self.graphql_result;
        self.graphql_result = graphql_result(&item.sig.output);
        visit::visit_impl_item_fn(self, item);
        self.graphql_result = old;
    }

    fn visit_expr_try(&mut self, expr: &'ast syn::ExprTry) {
        if self.graphql_result
            && let Expr::MethodCall(call) = expr.expr.as_ref()
            && store_receiver(&call.receiver)
            && matches!(
                call.method.to_string().as_str(),
                "get"
                    | "get_by_id"
                    | "insert"
                    | "update"
                    | "remove"
                    | "put"
                    | "count"
                    | "replace"
                    | "update_cluster"
            )
        {
            self.bare.push(call.method.to_string());
        }
        visit::visit_expr_try(self, expr);
    }
}

fn check(path: &Path) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name() != "tests" {
                check(&entry.path());
            }
        }
    } else if path.extension().is_some_and(|ext| ext == "rs") {
        let file = syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut boundaries = Boundaries::default();
        boundaries.visit_file(&file);
        assert!(
            boundaries.bare.is_empty(),
            "{}: bare store calls {:?}; map errors at the store boundary",
            path.display(),
            boundaries.bare
        );
    }
}

#[test]
fn resolvers_map_direct_store_errors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    check(&root.join("src/graphql.rs"));
    check(&root.join("src/graphql"));
}

#[test]
fn guard_detects_a_new_bare_store_call() {
    for source in [
        "fn example() -> Result<()> { store.network_map().insert(value)?; Ok(()) }",
        "fn example() -> Result<()> { get_store(ctx)?.network_map().insert(value)?; Ok(()) }",
    ] {
        let file = syn::parse_file(source).unwrap();
        let mut boundaries = Boundaries::default();
        boundaries.visit_file(&file);
        assert_eq!(boundaries.bare, ["insert"]);
    }
}

#[test]
fn guard_accepts_explicit_result_boundaries() {
    for source in [
        r#"fn example() -> Result<()> { store.network_map().insert(value).map_store_write("write", "network")?; Ok(()) }"#,
        r#"fn example() -> Result<()> { get_store(ctx)?.network_map().get(key).map_store_failure("read")?; Ok(()) }"#,
    ] {
        let file = syn::parse_file(source).unwrap();
        let mut boundaries = Boundaries::default();
        boundaries.visit_file(&file);
        assert_eq!(boundaries.bare, Vec::<String>::new());
    }
}
