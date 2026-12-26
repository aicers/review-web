//! The customer numbers the store holds.

use std::collections::BTreeSet;

use super::{planning::DataTable, *};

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
    /// A node is read together with its agents and external services. They
    /// add no number, and a missing one does not matter, but one that cannot
    /// be read fails the request, as a record of the places above does.
    highest: Option<ID>,
    /// The numbers of the customers that hold data, in ascending order as
    /// numbers, each once.
    ///
    /// A customer holds data if it has a node whose applied profile is the
    /// customer's, a time series generation policy, a model, a training
    /// definition, a Clumit Endpoint customer record or an endpoint: what
    /// `deleteCustomerData` finds to delete for a customer without an earlier
    /// deletion, apart from detection events. A draft profile, customer
    /// networks, an exclusion list, a watchlist, a deletion or detection events
    /// alone do not count.
    with_data: Vec<ID>,
}

impl CustomerNumbers {
    /// Reads the numbers from `store`, each table once and all of them under
    /// one read guard.
    ///
    /// The store has no way to list the nodes without looking up the agents
    /// and external services of each, so an unreadable row of those is an
    /// error too, although no number is taken from them.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock is poisoned or a row cannot be read. It
    /// names no data of a customer other than its number.
    pub(super) fn read(store: &RwLock<Store>) -> anyhow::Result<Self> {
        let store = read_store(store)?;
        let mut highest = None;
        let mut with_data = BTreeSet::new();
        for table in DataTable::ALL {
            table
                .any_row(&store, |row| {
                    with_data.extend(row.holder);
                    highest = highest.max(row.holder).max(row.draft);
                    // Every row is read.
                    false
                })
                .map_err(|error| match table {
                    // The store's context names the endpoint by its ID.
                    DataTable::Endpoints => anyhow!("{}", error.root_cause()),
                    _ => error,
                })
                .with_context(|| format!("reading the {}", table.rows_name()))?;
        }
        for job in store
            .customer_data_deletion_map()
            .iter(Direction::Forward, None)
        {
            let job = job.context("reading the customer data deletion jobs")?;
            highest = highest.max(Some(job.customer_id));
        }
        for row in store.customer_networks_map().iter() {
            let (customer_id, _) = row.context("reading the customer networks")?;
            highest = highest.max(Some(customer_id));
        }
        for row in store.network_lists_map().iter() {
            let (customer_id, _) = row.context("reading the exclusion lists and watchlists")?;
            highest = highest.max(Some(customer_id));
        }
        Ok(Self {
            highest: highest.map(ID::from),
            with_data: with_data.into_iter().map(ID::from).collect(),
        })
    }
}
