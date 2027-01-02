//! The customer numbers the store holds.

use std::{collections::BTreeSet, sync::RwLock};

use async_graphql::{ID, SimpleObject};
use review_database::{CustomerReferences, Store, event::Direction};

use super::planning::DataTable;

/// The customer numbers the Central Manager's records hold.
#[derive(SimpleObject)]
pub(super) struct CustomerNumbers {
    /// The highest customer number found in the places below, or null if none
    /// of them holds one:
    ///
    /// - nodes: the customer of the applied profile and that of the draft
    ///   profile;
    /// - Clumit Endpoint customers and endpoints;
    /// - customer data deletions, whatever their state, so the number of a
    ///   customer whose data was deleted still counts;
    /// - customer networks, exclusion lists and watchlists;
    /// - models, training definitions and time series generation policies.
    ///
    /// No other place is searched for numbers. A number found only elsewhere,
    /// such as in detection events, device identification data or capture
    /// channels, is not returned.
    ///
    /// A record of these places that cannot be read fails the request.
    highest: Option<ID>,
    /// The numbers of the customers that hold data, in ascending order as
    /// numbers, each once.
    ///
    /// A customer holds data if it has a node whose applied profile is the
    /// customer's, a time series generation policy, a model, a training
    /// definition, a Clumit Endpoint customer record or an endpoint: what
    /// `deleteCustomerData` finds to delete for a customer without an earlier
    /// deletion, apart from detection events and sensor history. A draft
    /// profile, customer networks, an exclusion list, a watchlist, a deletion,
    /// detection events or sensor history alone do not count. A node whose
    /// sensor is marked as moved does not count, even after its sensor agent
    /// is removed; its applied and draft customers still count in `highest`.
    with_data: Vec<ID>,
}

impl CustomerNumbers {
    /// Reads the numbers from `store`, all of them as of one moment.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock is poisoned or a row cannot be read. It
    /// names no data of a customer other than its number.
    pub(super) fn read(store: &RwLock<Store>) -> anyhow::Result<Self> {
        // References, marks and node rows are separate store reads. Keep writers
        // outside all three so both fields still describe the same moment.
        let store = store
            .write()
            .map_err(|_| anyhow::anyhow!("store lock poisoned"))?;
        let references = store.customer_references()?;
        let marked: BTreeSet<_> = store
            .marked_sensors()?
            .into_iter()
            .map(|mark| mark.sensor)
            .collect();
        let mut unmarked_customers = BTreeSet::new();
        if !marked.is_empty() {
            for node in store.node_map().iter(Direction::Forward, None) {
                let node = node?;
                if let Some(profile) = node.profile
                    && !marked.contains(&format!("piglet.{}", profile.hostname))
                {
                    unmarked_customers.insert(profile.customer_id);
                }
            }
        }
        let with_data: BTreeSet<u32> = DataTable::ALL
            .into_iter()
            .flat_map(|table| match table {
                DataTable::Nodes if !marked.is_empty() => &unmarked_customers,
                _ => table.holders(&references),
            })
            .copied()
            .collect();
        Ok(Self {
            highest: highest(&references).map(ID::from),
            with_data: with_data.into_iter().map(ID::from).collect(),
        })
    }
}

/// Returns the largest number in any field of `references`.
fn highest(references: &CustomerReferences) -> Option<u32> {
    // Without `..`, so that a table added to the store's read is not missed.
    let CustomerReferences {
        applied_profiles,
        draft_profiles,
        endpoint_customers,
        endpoints,
        data_deletion_jobs,
        customer_networks,
        network_lists,
        models,
        training_definitions,
        time_series_generation_policies,
    } = references;
    [
        applied_profiles,
        draft_profiles,
        endpoint_customers,
        endpoints,
        data_deletion_jobs,
        customer_networks,
        network_lists,
        models,
        training_definitions,
        time_series_generation_policies,
    ]
    .into_iter()
    .filter_map(BTreeSet::last)
    .max()
    .copied()
}
