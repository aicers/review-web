//! Customer-scoping utilities for GraphQL authorization.

mod event_sensor;
mod hostname;
mod model;
mod node;
mod scope;

pub(crate) use event_sensor::{
    customer_event_sensors, customer_sensor_names, customer_source_names,
    event_sensor_customer_id_map, event_sensor_names, sensor_names_by_customer,
};
pub(crate) use hostname::{
    check_hostname_access, check_hostnames_access, derive_customer_id_from_hostname,
    hostname_customer_id_map,
};
pub(crate) use model::{
    can_access_model, load_accessible_model, load_accessible_model_by_name, model_by_name,
};
pub(crate) use node::{can_access_node, load_accessible_node};
pub(crate) use scope::{check_customer_membership, is_member, is_system_admin, users_customers};
