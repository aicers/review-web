//! Signed URL protection before GraphQL argument secrecy can apply.

use std::{collections::HashSet, sync::Arc};

use async_graphql::{
    Name, Positioned, Request, ServerError, ServerResult, Value, Variables,
    extensions::{
        Extension, ExtensionContext, ExtensionFactory, NextParseQuery, NextPrepareRequest,
    },
    parser::types::{
        BaseType, Directive, DocumentOperations, ExecutableDocument, OperationDefinition,
        OperationType, Selection, SelectionSet, Type, TypeCondition, VariableDefinition,
    },
    registry::{MetaType, MetaTypeName, Registry},
};
use async_graphql_value::Value as ExecutableValue;

const PART_URLS_TYPE: &str = "PacketPartUrlsInput";

/// Protects signed URLs in documents and parser errors before logging.
///
/// Register last, nearest the parser. Defaults are checked before logging;
/// part variables cannot be used in public arguments anywhere in the document,
/// so a logger cannot substitute credentials across operations.
/// Conditionless inline fragments retain their enclosing type's secret metadata.
pub(super) struct SecretDocumentErrors;

impl ExtensionFactory for SecretDocumentErrors {
    fn create(&self) -> Arc<dyn Extension> {
        Arc::new(Self)
    }
}

#[async_trait::async_trait]
impl Extension for SecretDocumentErrors {
    async fn prepare_request(
        &self,
        ctx: &ExtensionContext<'_>,
        mut request: Request,
        next: NextPrepareRequest<'_>,
    ) -> ServerResult<Request> {
        // Leave syntax failures to parse_query, where errors are sanitized before
        // outer parsing/logging extensions receive them.
        if let Ok(document) = request.parsed_query()
            && needs_protection(document)
        {
            let mut document = document.clone();
            protect_document(
                &mut document,
                &mut request.variables,
                request.operation_name.as_deref(),
                &ctx.schema_env.registry,
            )?;
            request.set_parsed_query(document);
        }
        next.run(ctx, request).await
    }

    async fn parse_query(
        &self,
        ctx: &ExtensionContext<'_>,
        query: &str,
        variables: &Variables,
        next: NextParseQuery<'_>,
    ) -> ServerResult<ExecutableDocument> {
        let mut document = next.run(ctx, query, variables).await.map_err(|error| {
            if query.contains("uploadPacketExtraction") || query.contains(PART_URLS_TYPE) {
                sanitize(error)
            } else {
                error
            }
        })?;
        if !needs_protection(&document) {
            return Ok(document);
        }
        let registry = &ctx.schema_env.registry;
        for fragment in document.fragments.values_mut() {
            protect_fragments(
                &mut fragment.node.selection_set.node,
                fragment.node.type_condition.node.on.node.as_str(),
                registry,
            )?;
        }
        match &mut document.operations {
            DocumentOperations::Single(operation) => {
                protect_operation(&mut operation.node, registry)?;
            }
            DocumentOperations::Multiple(operations) => {
                for operation in operations.values_mut() {
                    protect_operation(&mut operation.node, registry)?;
                }
            }
        }
        Ok(document)
    }
}

fn sanitize(error: ServerError) -> ServerError {
    let mut sanitized = ServerError::new("invalid GraphQL document", None);
    sanitized.locations = error.locations;
    sanitized
}

fn needs_protection(document: &ExecutableDocument) -> bool {
    document
        .fragments
        .values()
        .any(|fragment| has_upload(&fragment.node.selection_set.node))
        || document.operations.iter().any(|(_, operation)| {
            has_upload(&operation.node.selection_set.node)
                || operation
                    .node
                    .variable_definitions
                    .iter()
                    .any(|definition| {
                        let mut ty = &definition.node.var_type.node;
                        while let BaseType::List(inner) = &ty.base {
                            ty = inner;
                        }
                        matches!(&ty.base, BaseType::Named(name) if name == PART_URLS_TYPE)
                    })
        })
}

fn has_upload(selection: &SelectionSet) -> bool {
    selection.items.iter().any(|item| match &item.node {
        Selection::Field(field) => {
            field.node.name.node == "uploadPacketExtraction"
                || has_upload(&field.node.selection_set.node)
        }
        Selection::InlineFragment(fragment) => has_upload(&fragment.node.selection_set.node),
        Selection::FragmentSpread(_) => false,
    })
}

fn protect_document(
    document: &mut ExecutableDocument,
    variables: &mut Variables,
    selected_name: Option<&str>,
    registry: &Registry,
) -> ServerResult<()> {
    let mut part_variables = HashSet::new();
    let mut whole_part_variables = HashSet::new();
    for selection in document
        .operations
        .iter()
        .map(|(_, op)| &op.node.selection_set.node)
        .chain(
            document
                .fragments
                .values()
                .map(|f| &f.node.selection_set.node),
        )
    {
        collect_parts(selection, &mut part_variables, &mut whole_part_variables);
    }
    // Logging substitutes request variables into every operation, including
    // unselected operations and shared fragments. Check names document-wide.
    for (_, operation) in document.operations.iter() {
        for definition in &operation.node.variable_definitions {
            let mut leaf = &definition.node.var_type.node;
            while let BaseType::List(inner) = &leaf.base {
                leaf = inner;
            }
            if matches!(&leaf.base, BaseType::Named(name) if name == PART_URLS_TYPE) {
                part_variables.insert(definition.node.name.node.clone());
            }
        }
    }
    for (_, operation) in document.operations.iter() {
        check_variable_uses(&operation.node.selection_set.node, &part_variables)?;
        check_directives(&operation.node.directives, &part_variables)?;
    }
    for fragment in document.fragments.values() {
        check_variable_uses(&fragment.node.selection_set.node, &part_variables)?;
        check_directives(&fragment.node.directives, &part_variables)?;
    }
    check_used_fragments(document)?;
    let only = document.operations.iter().len() == 1;
    match &mut document.operations {
        DocumentOperations::Single(operation) => {
            prepare_defaults(
                &mut operation.node,
                true,
                variables,
                &whole_part_variables,
                &part_variables,
                registry,
            )?;
        }
        DocumentOperations::Multiple(operations) => {
            for (name, operation) in operations {
                let selected = selected_name.map_or(only, |selected| selected == name.as_str());
                prepare_defaults(
                    &mut operation.node,
                    selected,
                    variables,
                    &whole_part_variables,
                    &part_variables,
                    registry,
                )?;
            }
        }
    }
    Ok(())
}

fn prepare_defaults(
    operation: &mut OperationDefinition,
    selected: bool,
    variables: &mut Variables,
    whole_part_variables: &HashSet<Name>,
    part_variables: &HashSet<Name>,
    registry: &Registry,
) -> ServerResult<()> {
    for definition in &mut operation.variable_definitions {
        let definition = &mut definition.node;
        let name = &definition.name.node;
        // Directive evaluation reads request variables before resolver defaults.
        // Explicit values, including null, take precedence over defaults.
        if selected
            && !variables.contains_key(name)
            && let Some(default) = &definition.default_value
        {
            variables.insert(name.clone(), default.node.clone());
        }
        protect_variable_default(
            definition,
            whole_part_variables.contains(&definition.name.node),
            part_variables.contains(&definition.name.node),
            registry,
        )?;
    }
    Ok(())
}

fn protect_variable_default(
    definition: &mut VariableDefinition,
    whole_parts: bool,
    secret: bool,
    registry: &Registry,
) -> ServerResult<()> {
    let Some(default) = &mut definition.default_value else {
        return Ok(());
    };
    if whole_parts
        && !matches!(&definition.var_type.node.base, BaseType::Named(name) if name == PART_URLS_TYPE)
    {
        return Err(ServerError::new("invalid parts type", Some(default.pos)));
    }
    let mut leaf = &definition.var_type.node;
    while let BaseType::List(inner) = &leaf.base {
        leaf = inner;
    }
    if matches!(&leaf.base, BaseType::Named(name) if name == PART_URLS_TYPE) {
        if !matches!(default.node, Value::Null) {
            if !valid_default(&definition.var_type.node, &default.node) {
                return Err(ServerError::new("invalid parts shape", Some(default.pos)));
            }
            default.node = Value::List(Vec::new());
        }
    } else if secret {
        if !valid_scalar_default(&definition.var_type.node, &default.node, registry) {
            return Err(ServerError::new(
                "invalid parts variable default",
                Some(default.pos),
            ));
        }
        // Variables nested inside the scalar literal can have String, Int or
        // JSON defaults. Their actual defaults are already bound above; omit
        // them from the document seen by request loggers.
        definition.default_value = None;
    }
    Ok(())
}

// Check reachability once for the whole document, without copying fragments.
// Unused fragments are rejected before their unrelated defaults can be logged.
fn check_used_fragments(document: &ExecutableDocument) -> ServerResult<()> {
    let mut pending = Vec::new();
    for (_, operation) in document.operations.iter() {
        collect_spreads(&operation.node.selection_set.node, &mut pending);
    }
    let mut used = HashSet::new();
    while let Some(name) = pending.pop() {
        if used.insert(name.clone())
            && let Some(fragment) = document.fragments.get(&name)
        {
            collect_spreads(&fragment.node.selection_set.node, &mut pending);
        }
    }
    if document.fragments.keys().any(|name| !used.contains(name)) {
        return Err(ServerError::new("unused GraphQL fragment", None));
    }
    Ok(())
}

fn collect_spreads(selection: &SelectionSet, names: &mut Vec<Name>) {
    for item in &selection.items {
        match &item.node {
            Selection::Field(field) => {
                collect_spreads(&field.node.selection_set.node, names);
            }
            Selection::InlineFragment(fragment) => {
                collect_spreads(&fragment.node.selection_set.node, names);
            }
            Selection::FragmentSpread(spread) => names.push(spread.node.fragment_name.node.clone()),
        }
    }
}

fn collect_parts(
    selection: &SelectionSet,
    variables: &mut HashSet<Name>,
    whole_variables: &mut HashSet<Name>,
) {
    for item in &selection.items {
        match &item.node {
            Selection::Field(field) => {
                if field.node.name.node == "uploadPacketExtraction" {
                    for (name, value) in &field.node.arguments {
                        if name.node == "parts" {
                            collect_variables(&value.node, variables);
                            if let ExecutableValue::Variable(name) = &value.node {
                                whole_variables.insert(name.clone());
                            }
                        }
                    }
                }
                collect_parts(&field.node.selection_set.node, variables, whole_variables);
            }
            Selection::InlineFragment(fragment) => {
                collect_parts(
                    &fragment.node.selection_set.node,
                    variables,
                    whole_variables,
                );
            }
            Selection::FragmentSpread(_) => {}
        }
    }
}

fn collect_variables(value: &ExecutableValue, variables: &mut HashSet<Name>) {
    match value {
        ExecutableValue::Variable(name) => {
            variables.insert(name.clone());
        }
        ExecutableValue::List(values) => {
            for value in values {
                collect_variables(value, variables);
            }
        }
        ExecutableValue::Object(values) => {
            for value in values.values() {
                collect_variables(value, variables);
            }
        }
        _ => {}
    }
}

fn check_value(value: &ExecutableValue, secrets: &HashSet<Name>) -> ServerResult<()> {
    match value {
        ExecutableValue::Variable(name) if secrets.contains(name) => {
            return Err(ServerError::new(
                "part URL variables require a secret argument",
                None,
            ));
        }
        ExecutableValue::List(values) => {
            for value in values {
                check_value(value, secrets)?;
            }
        }
        ExecutableValue::Object(values) => {
            for value in values.values() {
                check_value(value, secrets)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn check_directives(
    directives: &[Positioned<Directive>],
    secrets: &HashSet<Name>,
) -> ServerResult<()> {
    for directive in directives {
        for (_, value) in &directive.node.arguments {
            check_value(&value.node, secrets)?;
        }
    }
    Ok(())
}

fn check_variable_uses(selection: &SelectionSet, secrets: &HashSet<Name>) -> ServerResult<()> {
    for item in &selection.items {
        match &item.node {
            Selection::Field(field) => {
                for (name, value) in &field.node.arguments {
                    if !(field.node.name.node == "uploadPacketExtraction" && name.node == "parts") {
                        check_value(&value.node, secrets)?;
                    }
                }
                check_directives(&field.node.directives, secrets)?;
                check_variable_uses(&field.node.selection_set.node, secrets)?;
            }
            Selection::InlineFragment(fragment) => {
                check_directives(&fragment.node.directives, secrets)?;
                check_variable_uses(&fragment.node.selection_set.node, secrets)?;
            }
            Selection::FragmentSpread(spread) => {
                check_directives(&spread.node.directives, secrets)?;
            }
        }
    }
    Ok(())
}

fn valid_default(ty: &Type, value: &Value) -> bool {
    if matches!(value, Value::Null) {
        return ty.nullable;
    }
    match (&ty.base, value) {
        (BaseType::List(inner), Value::List(values)) => {
            values.iter().all(|value| valid_default(inner, value))
        }
        (BaseType::List(inner), value) => valid_default(inner, value),
        (BaseType::Named(_), value) => {
            super::packet_hold::part_urls_default_is_valid(value.clone())
        }
    }
}

fn valid_scalar_default(ty: &Type, value: &Value, registry: &Registry) -> bool {
    if matches!(value, Value::Null) {
        return ty.nullable;
    }
    match (&ty.base, value) {
        (BaseType::List(inner), Value::List(values)) => values
            .iter()
            .all(|value| valid_scalar_default(inner, value, registry)),
        (BaseType::List(inner), value) => valid_scalar_default(inner, value, registry),
        (BaseType::Named(name), value) => match registry.types.get(name.as_str()) {
            Some(MetaType::Scalar { is_valid, .. }) => {
                is_valid.as_ref().is_none_or(|is_valid| is_valid(value))
            }
            _ => false,
        },
    }
}

fn protect_operation(operation: &mut OperationDefinition, registry: &Registry) -> ServerResult<()> {
    let parent = match operation.ty {
        OperationType::Query => Some(registry.query_type.as_str()),
        OperationType::Mutation => registry.mutation_type.as_deref(),
        OperationType::Subscription => registry.subscription_type.as_deref(),
    };
    if let Some(parent) = parent {
        protect_fragments(&mut operation.selection_set.node, parent, registry)?;
    }
    Ok(())
}

fn protect_fragments(
    selection: &mut SelectionSet,
    parent: &str,
    registry: &Registry,
) -> ServerResult<()> {
    for item in &mut selection.items {
        match &mut item.node {
            Selection::InlineFragment(fragment) => {
                let condition = fragment.node.type_condition.get_or_insert_with(|| {
                    Positioned::new(
                        TypeCondition {
                            on: Positioned::new(Name::new(parent), fragment.pos),
                        },
                        fragment.pos,
                    )
                });
                protect_fragments(
                    &mut fragment.node.selection_set.node,
                    condition.node.on.node.as_str(),
                    registry,
                )?;
            }
            Selection::Field(field) => {
                let definition = registry
                    .types
                    .get(parent)
                    .and_then(|ty| ty.field_by_name(field.node.name.node.as_str()));
                if field.node.name.node == "uploadPacketExtraction"
                    && !definition
                        .and_then(|field| field.args.get("parts"))
                        .is_some_and(|parts| parts.is_secret)
                {
                    return Err(ServerError::new(
                        "invalid packet extraction operation",
                        Some(field.pos),
                    ));
                }
                let child =
                    definition.map_or("", |field| MetaTypeName::concrete_typename(&field.ty));
                protect_fragments(&mut field.node.selection_set.node, child, registry)?;
            }
            Selection::FragmentSpread(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_fragments_and_variable_names_are_preserved() {
        let mut document = async_graphql::parser::parse_query(
            r#"mutation First($parts: PacketPartUrlsInput = [{number: 1, url: "first"}]) {
                ...Upload
            }
            mutation Second($parts: PacketPartUrlsInput = [{number: 2, url: "second"}]) {
                ...Upload
            }
            fragment Upload on Mutation { uploadPacketExtraction(parts: $parts) { id } }"#,
        )
        .unwrap();
        let mut variables = Variables::default();
        protect_document(
            &mut document,
            &mut variables,
            Some("Second"),
            &Registry::default(),
        )
        .unwrap();
        assert_eq!(document.fragments.len(), 1);
        assert!(document.fragments.contains_key("Upload"));
        assert_eq!(variables.len(), 1);
        assert_eq!(
            variables.get("parts"),
            Some(&async_graphql::value!([{"number": 2, "url": "second"}]))
        );
        for (_, operation) in document.operations.iter() {
            assert_eq!(
                operation.node.variable_definitions[0].node.name.node,
                "parts"
            );
        }
    }
}
