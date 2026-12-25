//! The endpoints of a device.

use async_graphql::{Context, Result, SimpleObject, types::ID};
use review_database::{self as db, DaiVdiState};
use uuid::Uuid;

use super::{dai_refusal, request_time, timestamp};
use crate::graphql::timestamp::Timestamp;

/// Counts the reads of the endpoints of a device in the requests a test runs
/// with it.
#[cfg(test)]
#[derive(Clone, Default)]
pub(in crate::graphql::dai) struct EndpointReads(
    pub(in crate::graphql::dai) std::sync::Arc<std::sync::atomic::AtomicUsize>,
);

/// An endpoint of a device.
#[derive(SimpleObject)]
pub(super) struct DaiDeviceEndpoint {
    endpoint_id: ID,
    /// The host name the endpoint gave when it last connected; null if it gave
    /// none or is not enrolled any more.
    host_name: Option<String>,
    /// When its latest status report was received.
    last_report: Timestamp,
    /// Whether the endpoint is a virtual desktop; null if that is not known.
    vdi: Option<bool>,
    /// Until when the endpoint's key counts as duplicated; null if it does not
    /// at the time of the request.
    ///
    /// Two machines then use one endpoint key, and what they report is not used
    /// as evidence until that time.
    key_duplicated_until: Option<Timestamp>,
}

impl DaiDeviceEndpoint {
    /// Returns `endpoint` as it is at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if no report of the endpoint is stored, which one with
    /// a device always has.
    fn new(endpoint: db::DaiDeviceEndpoint, now: i64) -> Result<Self> {
        let last_report = endpoint
            .last_report
            .ok_or("review-database has no report of an endpoint of the device")?;
        Ok(Self {
            endpoint_id: ID(endpoint.endpoint.to_string()),
            host_name: endpoint.host_name.filter(|name| !name.is_empty()),
            last_report: timestamp(last_report),
            vdi: match endpoint.vdi {
                DaiVdiState::Unknown => None,
                DaiVdiState::Yes => Some(true),
                DaiVdiState::No => Some(false),
            },
            key_duplicated_until: endpoint
                .key_duplicated_until
                .filter(|until| now < *until)
                .map(timestamp),
        })
    }
}

/// Reads the endpoints the device `device` of `customer_id` has now, ordered
/// by id.
///
/// # Errors
///
/// Returns an error if the database operation fails.
pub(super) fn of_device(
    ctx: &Context<'_>,
    customer_id: u32,
    device: Uuid,
) -> Result<Vec<DaiDeviceEndpoint>> {
    #[cfg(test)]
    if let Some(EndpointReads(reads)) = ctx.data_opt::<EndpointReads>() {
        reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    let now = request_time(ctx)?;
    let store = crate::graphql::get_store(ctx)?;
    store
        .dai_device_endpoints(customer_id, device)
        .map_err(dai_refusal)?
        .into_iter()
        .map(|endpoint| DaiDeviceEndpoint::new(endpoint, now))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000;

    fn stored() -> db::DaiDeviceEndpoint {
        db::DaiDeviceEndpoint {
            endpoint: Uuid::from_u128(1),
            host_name: Some("host-1".to_string()),
            first_report: Some(1),
            last_report: Some(2),
            vdi: DaiVdiState::Unknown,
            audit_policy: None,
            os_family: None,
            key_duplicated_until: None,
        }
    }

    fn read(endpoint: db::DaiDeviceEndpoint) -> DaiDeviceEndpoint {
        DaiDeviceEndpoint::new(endpoint, NOW).unwrap()
    }

    #[test]
    fn an_unknown_vdi_state_is_null_and_not_false() {
        for (vdi, expected) in [
            (DaiVdiState::Unknown, None),
            (DaiVdiState::Yes, Some(true)),
            (DaiVdiState::No, Some(false)),
        ] {
            assert_eq!(
                read(db::DaiDeviceEndpoint { vdi, ..stored() }).vdi,
                expected
            );
        }
    }

    #[test]
    fn an_endpoint_without_a_host_name_has_none() {
        for (host_name, expected) in [(None, None), (Some(""), None), (Some("a"), Some("a"))] {
            let endpoint = read(db::DaiDeviceEndpoint {
                host_name: host_name.map(ToString::to_string),
                ..stored()
            });
            assert_eq!(endpoint.host_name.as_deref(), expected);
        }
    }

    #[test]
    fn a_key_counts_as_duplicated_until_just_before_the_time() {
        for (until, is_set) in [
            (None, false),
            (Some(NOW - 1), false),
            (Some(NOW), false),
            (Some(NOW + 1), true),
        ] {
            let endpoint = read(db::DaiDeviceEndpoint {
                key_duplicated_until: until,
                ..stored()
            });
            assert_eq!(endpoint.key_duplicated_until.is_some(), is_set, "{until:?}");
        }
    }

    #[test]
    fn an_endpoint_without_a_report_is_an_error_that_names_nothing() {
        let endpoint = db::DaiDeviceEndpoint {
            last_report: None,
            ..stored()
        };
        let error = DaiDeviceEndpoint::new(endpoint, NOW).err().unwrap();
        assert!(!error.message.contains("host-1"), "{}", error.message);
    }
}
