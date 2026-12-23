//! Refusals of input values that do not repeat the value.
//!
//! The GraphQL library names a value it refuses in two places: the validation
//! of a request, for a value an enum does not have, and the parsing of an
//! argument, for any value of a wrong type. The second one sees such a value
//! only if the validation skipped its argument, as it does when the argument
//! uses a variable that was declared but not sent. Values of the operator
//! context may name people, so neither place may repeat one.

use std::{borrow::Cow, sync::Arc};

use async_graphql::{
    InputType, InputValueError, InputValueResult, ServerError, ValidationResult, Value,
    extensions::{Extension, ExtensionContext, ExtensionFactory, NextValidation},
    registry::Registry,
};

use super::context::DaiCriticality;

/// An input value of the type `T` whose parse error does not repeat it.
pub(super) struct Unechoed<T>(pub(super) T);

impl<T: InputType> InputType for Unechoed<T> {
    type RawValueType = T::RawValueType;

    fn type_name() -> Cow<'static, str> {
        T::type_name()
    }

    fn qualified_type_name() -> String {
        T::qualified_type_name()
    }

    fn create_type_info(registry: &mut Registry) -> String {
        T::create_type_info(registry)
    }

    fn parse(value: Option<Value>) -> InputValueResult<Self> {
        T::parse(value)
            .map(Self)
            .map_err(|_| InputValueError::custom("the value is not valid for this type"))
    }

    fn to_value(&self) -> Value {
        self.0.to_value()
    }

    fn as_raw_value(&self) -> Option<&Self::RawValueType> {
        self.0.as_raw_value()
    }
}

/// Removes an unknown criticality from the validation errors of a request.
pub(in crate::graphql) struct UnechoedCriticalityExtension;

impl ExtensionFactory for UnechoedCriticalityExtension {
    fn create(&self) -> Arc<dyn Extension> {
        Arc::new(Self)
    }
}

#[async_trait::async_trait]
impl Extension for UnechoedCriticalityExtension {
    async fn validation(
        &self,
        ctx: &ExtensionContext<'_>,
        next: NextValidation<'_>,
    ) -> Result<ValidationResult, Vec<ServerError>> {
        next.run(ctx).await.map_err(|mut errors| {
            for error in &mut errors {
                remove_criticality(&mut error.message);
            }
            errors
        })
    }
}

/// Replaces the end of `message`, which holds the value, with what the
/// library says of a value of a wrong type, if the message is the refusal of
/// an unknown criticality.
fn remove_criticality(message: &mut String) {
    let name = <DaiCriticality as InputType>::type_name();
    let refusal = format!("enumeration type \"{name}\" does not contain the value ");
    if let Some((place, _)) = message.split_once(&refusal) {
        *message = format!("{place}expected type \"{name}\"");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asserts that the wrapper of `T` has the names of `T`, and that it
    /// parses `value` and gives it back as `T` does.
    fn assert_same_as_wrapped<T: InputType>(value: &Value) {
        assert_eq!(Unechoed::<T>::type_name(), T::type_name());
        assert_eq!(
            Unechoed::<T>::qualified_type_name(),
            T::qualified_type_name()
        );
        assert_eq!(
            Unechoed::<T>::create_type_info(&mut Registry::default()),
            T::create_type_info(&mut Registry::default())
        );

        let Ok(plain) = T::parse(Some(value.clone())) else {
            panic!("{value} is a value of the type");
        };
        let Ok(unechoed) = Unechoed::<T>::parse(Some(value.clone())) else {
            panic!("{value} is a value of the wrapped type");
        };
        assert_eq!(unechoed.to_value(), plain.to_value());
        assert_eq!(
            unechoed.as_raw_value().is_some(),
            plain.as_raw_value().is_some()
        );
    }

    #[test]
    fn the_wrapper_is_its_type_in_everything_but_the_parse_error() {
        let text = Value::from("Kim");
        assert_same_as_wrapped::<String>(&text);
        assert_same_as_wrapped::<Vec<String>>(&Value::List(vec![text.clone()]));
        // An optional type has no `!`, and a null value has no raw value.
        assert_same_as_wrapped::<Option<String>>(&text);
        assert_same_as_wrapped::<Option<String>>(&Value::Null);
        assert_same_as_wrapped::<DaiCriticality>(&Value::from("LOW"));
    }
}
