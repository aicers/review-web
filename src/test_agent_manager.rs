//! Test-only `AgentManager` implementations with shared required-method fallbacks.
// The generated error bodies share a single source line for coverage.
macro_rules! define_test_agent_manager {
    ($d:tt; $( $name:ident ($($signature:tt)*) )*) => {
        macro_rules! impl_test_agent_manager {
            ($d manager:ty { $d( $d(#[$d attr:meta])* async fn $d method:ident $d args:tt $d(-> $d ret:ty)? $d body:block )* }) => {
                impl_test_agent_manager!(@next [$d manager] [$d($d method)*] [$(($name ($($signature)*)))*] [] [$d( $d(#[$d attr])* async fn $d method $d args $d(-> $d ret)? $d body )*]);
            };
            (@next [$d manager:ty] [$d($d names:ident)*] [($d name:ident $d signature:tt) $d($d rest:tt)*] [$d($d fallback:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@scan [$d manager] [$d($d names)*] [$d($d names)*] [$d name $d signature] [$d($d rest)*] [$d($d fallback)*] [$d($d methods)*]);
            };
            $( (@scan [$d manager:ty] [$d($d names:ident)*] [$name $d($d tail:ident)*] [$name $d signature:tt] [$d($d rest:tt)*] [$d($d fallback:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@next [$d manager] [$d($d names)*] [$d($d rest)*] [$d($d fallback)*] [$d($d methods)*]);
            }; )*
            (@scan [$d manager:ty] [$d($d names:ident)*] [$d other:ident $d($d tail:ident)*] [$d name:ident $d signature:tt] [$d($d rest:tt)*] [$d($d fallback:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@scan [$d manager] [$d($d names)*] [$d($d tail)*] [$d name $d signature] [$d($d rest)*] [$d($d fallback)*] [$d($d methods)*]);
            };
            (@scan [$d manager:ty] [$d($d names:ident)*] [] [$d name:ident $d signature:tt] [$d($d rest:tt)*] [$d($d fallback:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@next [$d manager] [$d($d names)*] [$d($d rest)*] [$d($d fallback)* $d signature] [$d($d methods)*]);
            };
            (@next [$d manager:ty] [$d($d names:ident)*] [] [$d($d fallback:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@emit [$d manager] [] [$d($d fallback)*] [$d($d methods)*]);
            };
            (@emit [$d manager:ty] [$d($d generated:tt)*] [(unit $d($d signature:tt)*) $d($d rest:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@emit [$d manager] [$d($d generated)* $d($d signature)* {}] [$d($d rest)*] [$d($d methods)*]);
            };
            (@emit [$d manager:ty] [$d($d generated:tt)*] [($d($d signature:tt)*) $d($d rest:tt)*] [$d($d methods:tt)*]) => {
                impl_test_agent_manager!(@emit [$d manager] [$d($d generated)* $d($d signature)* { anyhow::bail!("unexpected call") }] [$d($d rest)*] [$d($d methods)*]);
            };
            (@emit [$d manager:ty] [$d($d generated:tt)*] [] [$d($d methods:tt)*]) => {
                #[async_trait::async_trait]
                impl crate::backend::AgentManager for $d manager { $d($d generated)* $d($d methods)* }
            };
        }
    };
}

define_test_agent_manager! { $;
    request_customer_data_deletion (async fn request_customer_data_deletion(&self, _targets: &[crate::customer_data_deletion::CustomerDataDeletionTarget]) -> Result<(), anyhow::Error>)
    send_agent_specific_internal_networks (async fn send_agent_specific_internal_networks(&self, _networks: &[crate::graphql::NetworksTargetAgentLookupKeysPair]) -> Result<Vec<String>, anyhow::Error>)
    send_agent_specific_exclusion_list (async fn send_agent_specific_exclusion_list(&self, _networks: &[crate::graphql::NetworkListItemsTargetAgentLookupKeysPair]) -> Result<Vec<String>, anyhow::Error>)
    send_agent_specific_watchlist (async fn send_agent_specific_watchlist(&self, _networks: &[crate::graphql::NetworkListItemsTargetAgentLookupKeysPair]) -> Result<Vec<String>, anyhow::Error>)
    online_apps_by_host_id (async fn online_apps_by_host_id(&self) -> Result<std::collections::HashMap<String, Vec<(String, String)>>, anyhow::Error>)
    time_series_generation_policies_changed (unit async fn time_series_generation_policies_changed(&self, _generators: &[review_database::ModelInstance]))
    capabilities (async fn capabilities(&self, _hostname: &str) -> Result<std::collections::BTreeSet<String>, anyhow::Error>)
    get_resource_usage (async fn get_resource_usage(&self, _hostname: &str) -> Result<review_protocol::types::ResourceUsage, anyhow::Error>)
    halt (async fn halt(&self, _hostname: &str) -> Result<(), anyhow::Error>)
    ping (async fn ping(&self, _hostname: &str) -> Result<std::time::Duration, anyhow::Error>)
    reboot (async fn reboot(&self, _hostname: &str) -> Result<(), anyhow::Error>)
    update_config (async fn update_config(&self, _agent_lookup_key: &str) -> Result<(), anyhow::Error>)
}
