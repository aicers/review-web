//! Signed URL protection before GraphQL argument secrecy can apply.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use async_graphql::{
    Name, Positioned, Request, ServerError, ServerResult, Value, Variables,
    extensions::{
        Extension, ExtensionContext, ExtensionFactory, NextParseQuery, NextPrepareRequest,
    },
    parser::types::{
        BaseType, Directive, DocumentOperations, ExecutableDocument, FragmentDefinition,
        OperationDefinition, OperationType, Selection, SelectionSet, Type, TypeCondition,
        VariableDefinition,
    },
    registry::{MetaType, MetaTypeName, Registry},
};
use async_graphql_value::Value as ExecutableValue;

const PART_URLS_TYPE: &str = "PacketPartUrlsInput";
type Fragments = HashMap<Name, Positioned<FragmentDefinition>>;

/// Protects signed URLs in documents and parser errors before logging.
///
/// Register last, nearest the parser. Defaults are checked before logging;
/// variables and fragments are isolated by operation so a logger cannot
/// substitute one operation's credentials into another operation's arguments.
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
            isolate_operations(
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
        let mut document = next.run(ctx, query, variables).await.map_err(sanitize)?;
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

fn isolate_operations(
    document: &mut ExecutableDocument,
    variables: &mut Variables,
    selected_name: Option<&str>,
    registry: &Registry,
) -> ServerResult<()> {
    let original_variables = std::mem::take(variables);
    let original_fragments = std::mem::take(&mut document.fragments);
    let mut used_fragments = HashSet::new();
    // Prefix every definition and reference, and discard original bindings.
    // Distinct prefixes ending in an underscore cannot overlap across scopes.
    let only = document.operations.iter().len() == 1;
    match &mut document.operations {
        DocumentOperations::Single(operation) => {
            prepare_operation(
                &mut operation.node,
                "__packet_extraction_0_",
                true,
                &original_variables,
                variables,
                &original_fragments,
                &mut document.fragments,
                &mut used_fragments,
                registry,
            )?;
        }
        DocumentOperations::Multiple(operations) => {
            for (index, (name, operation)) in operations.iter_mut().enumerate() {
                let selected = selected_name.map_or(only, |selected| selected == name.as_str());
                prepare_operation(
                    &mut operation.node,
                    &format!("__packet_extraction_{index}_"),
                    selected,
                    &original_variables,
                    variables,
                    &original_fragments,
                    &mut document.fragments,
                    &mut used_fragments,
                    registry,
                )?;
            }
        }
    }
    if original_fragments
        .keys()
        .any(|name| !used_fragments.contains(name))
    {
        return Err(ServerError::new("unused GraphQL fragment", None));
    }

    Ok(())
}

// Keeping scope preparation together makes selection and default precedence explicit.
#[allow(clippy::too_many_arguments)]
fn prepare_operation(
    operation: &mut OperationDefinition,
    prefix: &str,
    selected: bool,
    original_variables: &Variables,
    variables: &mut Variables,
    original_fragments: &Fragments,
    fragments: &mut Fragments,
    used_fragments: &mut HashSet<Name>,
    registry: &Registry,
) -> ServerResult<()> {
    let mut scoped_fragments = HashMap::new();
    clone_fragments(
        &operation.selection_set.node,
        original_fragments,
        &mut scoped_fragments,
    );
    used_fragments.extend(scoped_fragments.keys().cloned());
    let mut part_variables = HashSet::new();
    let mut whole_part_variables = HashSet::new();
    collect_parts(
        &operation.selection_set.node,
        &mut part_variables,
        &mut whole_part_variables,
    );
    for fragment in scoped_fragments.values() {
        collect_parts(
            &fragment.node.selection_set.node,
            &mut part_variables,
            &mut whole_part_variables,
        );
    }
    // A malformed document may use a credential-typed variable only in a
    // nonsecret argument. Protect it even without an upload field.
    for definition in &operation.variable_definitions {
        let mut leaf = &definition.node.var_type.node;
        while let BaseType::List(inner) = &leaf.base {
            leaf = inner;
        }
        if matches!(&leaf.base, BaseType::Named(name) if name == PART_URLS_TYPE) {
            part_variables.insert(definition.node.name.node.clone());
        }
    }
    check_variable_uses(&operation.selection_set.node, &part_variables)?;
    check_directives(&operation.directives, &part_variables)?;
    for fragment in scoped_fragments.values() {
        check_variable_uses(&fragment.node.selection_set.node, &part_variables)?;
        check_directives(&fragment.node.directives, &part_variables)?;
    }
    for definition in &mut operation.variable_definitions {
        let definition = &mut definition.node;
        let original_name = definition.name.node.clone();
        let name = scoped_name(prefix, &original_name);
        // Directive evaluation reads request variables before resolver defaults.
        // Bind defaults in the selected scope, with explicit null still winning.
        if selected
            && let Some(value) = original_variables.get(&original_name).or_else(|| {
                definition
                    .default_value
                    .as_ref()
                    .map(|default| &default.node)
            })
        {
            variables.insert(name.clone(), value.clone());
        }
        protect_variable_default(
            definition,
            whole_part_variables.contains(&original_name),
            part_variables.contains(&original_name),
            registry,
        )?;
        definition.name.node = name;
    }
    rename_directives(&mut operation.directives, prefix);
    rename_selection(&mut operation.selection_set.node, prefix);
    for (name, mut fragment) in scoped_fragments {
        rename_directives(&mut fragment.node.directives, prefix);
        rename_selection(&mut fragment.node.selection_set.node, prefix);
        fragments.insert(scoped_name(prefix, &name), fragment);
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

fn scoped_name(prefix: &str, name: &Name) -> Name {
    Name::new(format!("{prefix}{name}"))
}

fn clone_fragments(selection: &SelectionSet, original: &Fragments, fragments: &mut Fragments) {
    let mut pending = Vec::new();
    collect_spreads(selection, &mut pending);
    while let Some(name) = pending.pop() {
        if !fragments.contains_key(&name)
            && let Some(fragment) = original.get(&name)
        {
            collect_spreads(&fragment.node.selection_set.node, &mut pending);
            fragments.insert(name, fragment.clone());
        }
    }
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

fn rename_value(value: &mut ExecutableValue, prefix: &str) {
    match value {
        ExecutableValue::Variable(name) => *name = scoped_name(prefix, name),
        ExecutableValue::List(values) => {
            for value in values {
                rename_value(value, prefix);
            }
        }
        ExecutableValue::Object(values) => {
            for value in values.values_mut() {
                rename_value(value, prefix);
            }
        }
        _ => {}
    }
}

fn rename_directives(directives: &mut [Positioned<Directive>], prefix: &str) {
    for directive in directives {
        for (_, value) in &mut directive.node.arguments {
            rename_value(&mut value.node, prefix);
        }
    }
}

fn rename_selection(selection: &mut SelectionSet, prefix: &str) {
    for item in &mut selection.items {
        match &mut item.node {
            Selection::Field(field) => {
                for (_, value) in &mut field.node.arguments {
                    rename_value(&mut value.node, prefix);
                }
                rename_directives(&mut field.node.directives, prefix);
                rename_selection(&mut field.node.selection_set.node, prefix);
            }
            Selection::InlineFragment(fragment) => {
                rename_directives(&mut fragment.node.directives, prefix);
                rename_selection(&mut fragment.node.selection_set.node, prefix);
            }
            Selection::FragmentSpread(spread) => {
                spread.node.fragment_name.node =
                    scoped_name(prefix, &spread.node.fragment_name.node);
                rename_directives(&mut spread.node.directives, prefix);
            }
        }
    }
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
