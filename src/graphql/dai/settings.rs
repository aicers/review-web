//! The device identification settings of each customer.

use std::sync::OnceLock;

use async_graphql::{Context, InputObject, Object, Result, SimpleObject, StringNumber, types::ID};
use review_database::{DaiConfigError, DaiSettings, DaiSettingsUpdate, DaiSitesInUse, Store};

use super::host::DaiHostObservationKind;
use super::{DaiObservationKind, accessible_customer, dai_refusal, timestamp};
use crate::graphql::{Role, RoleGuard, timestamp::Timestamp};

#[derive(Default)]
pub(super) struct DaiSettingsQuery;

#[Object]
impl DaiSettingsQuery {
    /// The device identification settings of each customer of
    /// `customerIds`, one entry per id, in order.
    ///
    /// A customer whose settings were never written reads as disabled, never
    /// enabled, an inactivity multiplier of 2, 24 hours without a lease, 180
    /// days of evidence aging, no realm, a coverage alert below 50 percent,
    /// 180 days of history and both revisions 0. The ten settable observation
    /// kinds are enabled except `SYN_FINGERPRINT`, all with null `enabledAt`.
    /// `NEIGHBOR_DISCOVERY` is off, with null `enabledAt`, for a customer whose
    /// settings were saved before it existed.
    /// The four `hostObservationKinds` are all on, with null `enabledAt`, also
    /// for a customer that saved other settings but never these. One id the
    /// caller is not a member of refuses the whole call with `Forbidden`.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_customer_settings(
        &self,
        ctx: &Context<'_>,
        customer_ids: Vec<ID>,
    ) -> Result<Vec<DaiCustomerSettings>> {
        let customer_ids = customer_ids
            .iter()
            .map(|customer_id| accessible_customer(ctx, customer_id))
            .collect::<Result<Vec<_>>>()?;
        let store = crate::graphql::get_store(ctx)?;
        customer_ids
            .into_iter()
            .map(|customer_id| {
                let inner = store.dai_settings(customer_id).map_err(dai_refusal)?;
                Ok(DaiCustomerSettings::new(customer_id, inner))
            })
            .collect()
    }
}

#[derive(Default)]
pub(super) struct DaiSettingsMutation;

#[Object]
impl DaiSettingsMutation {
    /// Replaces every settable device identification setting of the customer
    /// with `input`, given the stored settings `revision`, and returns the
    /// stored settings with the new revision. Only `coverageAlertPercent`,
    /// `historyRetentionDays` and `hostObservationKinds` keep their stored
    /// values when they are left out or null.
    ///
    /// The customer is left with a stored default site. Turning
    /// `deviceAccountIdentification` on records the time of the write as the
    /// last-enabled time; turning it off keeps it. A multiplier or a time of
    /// 0, an empty realm name, a `coverageAlertPercent` outside 0 to 100, or
    /// a `historyRetentionDays` outside 90 to 365, is refused and changes
    /// nothing. A `revision` other than the
    /// stored one is refused with the error code `STALE_REVISION`, whose
    /// `storedRevision` extension holds the stored revision.
    ///
    /// Only the ten new observation kinds are settable by
    /// `observationKinds`. Always-on kinds, the kinds of what endpoints report
    /// and duplicates in it are refused without writing anything, and so are
    /// duplicates in `hostObservationKinds`.
    /// Turning a kind on starts collection at the time of the write; the time
    /// it was off is never filled in. A kind left on keeps its `enabledAt`,
    /// including null; turning it off clears `enabledAt`.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn update_dai_customer_settings(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        revision: StringNumber<u64>,
        input: DaiCustomerSettingsInput,
    ) -> Result<DaiCustomerSettings> {
        let (customer_id, _lock, _send, store) =
            super::writable_customer_gated(ctx, &customer_id).await?;
        let coverage_alert_percent = input
            .coverage_alert_percent
            .map(u8::try_from)
            .transpose()
            .map_err(|_| DaiConfigError::InvalidSettings {
                field: "coverage_alert_percent",
            })?;
        let history_retention_days = input
            .history_retention_days
            .map(u32::try_from)
            .transpose()
            .map_err(|_| DaiConfigError::InvalidSettings {
                field: "history_retention_days",
            })?;
        let update = DaiSettingsUpdate {
            observation_kinds: input
                .observation_kinds
                .into_iter()
                .map(Into::into)
                .collect(),
            device_account_identification: input.device_account_identification,
            inactivity_multiplier: input.inactivity_multiplier,
            no_lease_inactivity_secs: input.no_lease_inactivity_secs.0,
            evidence_aging_secs: input.evidence_aging_secs.0,
            kerberos_preauth_realms: input.kerberos_preauth_realms,
            coverage_alert_percent,
            history_retention_days,
            host_kinds: input
                .host_observation_kinds
                .map(|kinds| kinds.into_iter().map(Into::into).collect()),
        };
        let inner = store
            .set_dai_settings(customer_id, revision.0, &update)
            .map_err(dai_refusal)?;
        Ok(DaiCustomerSettings::new(customer_id, inner))
    }
}

/// The device identification settings of a customer.
struct DaiCustomerSettings {
    customer_id: u32,
    inner: DaiSettings,
    sites_in_use: OnceLock<Result<DaiSitesInUse>>,
}

impl DaiCustomerSettings {
    fn new(customer_id: u32, inner: DaiSettings) -> Self {
        Self {
            customer_id,
            inner,
            sites_in_use: OnceLock::new(),
        }
    }

    /// Reads both site fields together when either is first requested.
    fn sites_in_use(&self, store: &Store) -> Result<&DaiSitesInUse> {
        self.sites_in_use
            .get_or_init(|| {
                store
                    .dai_sites_in_use(self.customer_id)
                    .map_err(dai_refusal)
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

#[Object]
impl DaiCustomerSettings {
    /// The ID of the customer.
    async fn customer_id(&self) -> ID {
        ID(self.customer_id.to_string())
    }

    /// Whether the customer's sensors and listed capture channels use two
    /// or more sites, including while device identification is off.
    async fn multi_site(&self, ctx: &Context<'_>) -> Result<bool> {
        let store = crate::graphql::get_store(ctx)?;
        Ok(self.sites_in_use(&store)?.multi_site)
    }

    /// The token of the one site in use; null for a multi-site customer or
    /// one without a stored site, including while DAI is off.
    async fn site_in_use(&self, ctx: &Context<'_>) -> Result<Option<&str>> {
        let store = crate::graphql::get_store(ctx)?;
        Ok(self.sites_in_use(&store)?.single_site.as_deref())
    }

    /// Whether device account identification is enabled. While it is off,
    /// `daiResolve` answers with IP subjects only.
    async fn device_account_identification(&self) -> bool {
        self.inner.device_account_identification
    }

    /// When device account identification was last turned on; null if it
    /// never was.
    async fn last_enabled_time(&self) -> Option<Timestamp> {
        self.inner.last_enabled_time.map(timestamp)
    }

    /// The multiple of a lease time after which a device with a lease is
    /// inactive.
    async fn inactivity_multiplier(&self) -> u32 {
        self.inner.inactivity_multiplier
    }

    /// The time, in seconds, after which a device without a lease is
    /// inactive.
    async fn no_lease_inactivity_secs(&self) -> StringNumber<u64> {
        StringNumber(self.inner.no_lease_inactivity_secs)
    }

    /// The time, in seconds, after which evidence ages out.
    async fn evidence_aging_secs(&self) -> StringNumber<u64> {
        StringNumber(self.inner.evidence_aging_secs)
    }

    /// The Kerberos realms confirmed to enforce pre-authentication, in the
    /// order given.
    async fn kerberos_preauth_realms(&self) -> &[String] {
        &self.inner.kerberos_preauth_realms
    }

    /// The ten settable observation kinds, in kind number order.
    /// `NEIGHBOR_DISCOVERY` is on by default, but off, with null `enabledAt`, for
    /// a customer whose settings were saved before it existed.
    async fn observation_kinds(&self) -> Vec<DaiObservationKindSetting> {
        self.inner
            .observation_kinds
            .iter()
            .map(|setting| DaiObservationKindSetting {
                kind: setting.kind.into(),
                enabled: setting.enabled,
                enabled_at: setting.enabled_at.map(timestamp),
            })
            .collect()
    }

    /// The four kinds of evidence endpoints send, in the order of
    /// `DaiHostObservationKind`. All four are on for a customer that never set
    /// them.
    async fn host_observation_kinds(&self) -> Result<Vec<DaiHostObservationKindSetting>> {
        self.inner
            .host_kinds
            .iter()
            .map(|setting| {
                Ok(DaiHostObservationKindSetting {
                    kind: setting.kind.try_into()?,
                    enabled: setting.enabled,
                    enabled_at: setting.enabled_at.map(timestamp),
                })
            })
            .collect()
    }

    /// The percent below which the coverage of a site is low, 0 to 100: 50
    /// for a customer that never set it. 0 turns the coverage alert off. See
    /// `daiCoverage` for when the alert opens and closes.
    async fn coverage_alert_percent(&self) -> u8 {
        self.inner.coverage_alert_percent
    }

    /// The number of days the history of the customer's devices and accounts
    /// is kept, 90 to 365: 180 for a customer that never set it. It applies
    /// to all device and account history of the customer.
    async fn history_retention_days(&self) -> u32 {
        self.inner.history_retention_days
    }

    /// The settings revision, incremented by every settings write.
    async fn revision(&self) -> StringNumber<u64> {
        StringNumber(self.inner.revision)
    }

    /// The relay site table revision, incremented by every replacement of
    /// the table.
    async fn relay_revision(&self) -> StringNumber<u64> {
        StringNumber(self.inner.relay_revision)
    }
}

/// The settable device identification settings of a customer.
#[derive(InputObject)]
struct DaiCustomerSettingsInput {
    /// The new observation kinds to enable; omitted new kinds are disabled.
    /// Always-on kinds, `DC_LOG`, `WINDOWS_LOGON`, `LINUX_LOGON`,
    /// `HOST_STATE` and `ENDPOINT_REPORT`, and duplicates are refused.
    observation_kinds: Vec<DaiObservationKind>,
    /// Whether device account identification is enabled. While it is off,
    /// `daiResolve` answers with IP subjects only.
    device_account_identification: bool,
    /// The multiple of a lease time after which a device with a lease is
    /// inactive; at least 1.
    inactivity_multiplier: u32,
    /// The time, in seconds, after which a device without a lease is
    /// inactive; at least 1.
    no_lease_inactivity_secs: StringNumber<u64>,
    /// The time, in seconds, after which evidence ages out; at least 1.
    evidence_aging_secs: StringNumber<u64>,
    /// The Kerberos realms confirmed to enforce pre-authentication; each
    /// non-empty.
    kerberos_preauth_realms: Vec<String>,
    /// The percent below which the coverage of a site is low, 0 to 100; 0
    /// turns the coverage alert off. Left out or null, the stored value
    /// stays.
    ///
    /// Changing it forgets the coverage alerts and the evaluations counted so
    /// far, and so does turning device identification on. If the coverage is
    /// still low, the alert opens again only after three new evaluations.
    // Wider than its limits, so that every number outside them gets the same
    // refusal.
    coverage_alert_percent: Option<i64>,
    /// The number of days the history of the customer's devices and accounts
    /// is kept, 90 to 365. Left out or null, the stored value stays.
    ///
    /// It applies to all device and account history of the customer. A
    /// shorter period deletes everything older at the next retention run,
    /// which cannot be undone. A longer one brings nothing back.
    // Wider than its limits, as above.
    history_retention_days: Option<i64>,
    /// The kinds of evidence from endpoints to have on; the others are turned
    /// off, so an empty list turns all four off. Left out or null, the stored
    /// values stay. A kind given twice is refused.
    host_observation_kinds: Option<Vec<DaiHostObservationKind>>,
}

/// The collection setting of one new observation kind.
#[derive(SimpleObject)]
struct DaiObservationKindSetting {
    kind: DaiObservationKind,
    enabled: bool,
    /// When collection was enabled; null while off or without a stored time.
    enabled_at: Option<Timestamp>,
}

/// The collection setting of a kind of evidence from endpoints.
#[derive(SimpleObject)]
struct DaiHostObservationKindSetting {
    kind: DaiHostObservationKind,
    enabled: bool,
    /// When collection was enabled; null while off or without a stored time.
    enabled_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::DaiCustomerSettings;
    use crate::graphql::TestSchema;
    use crate::graphql::dai::tests::{CUSTOMER, default_site, sensor};

    #[tokio::test]
    async fn site_fields_share_a_snapshot_across_a_site_write() {
        let schema = TestSchema::new().await;
        let store = schema.store();
        let a = sensor(&store, "a.example.com", CUSTOMER);
        let default = default_site(&store, CUSTOMER);
        let settings = DaiCustomerSettings::new(CUSTOMER, store.dai_settings(CUSTOMER).unwrap());
        assert!(!settings.sites_in_use(&store).unwrap().multi_site);

        store
            .create_dai_site(
                CUSTOMER,
                "North",
                &[],
                &[review_database::ChannelMember {
                    sensor: a,
                    input_port: "port".to_string(),
                    channel_vlan: None,
                }],
            )
            .unwrap();
        assert!(store.dai_sites_in_use(CUSTOMER).unwrap().multi_site);
        assert_eq!(
            settings
                .sites_in_use(&store)
                .unwrap()
                .single_site
                .as_deref(),
            Some(default.as_str())
        );

        let fresh = DaiCustomerSettings::new(CUSTOMER, store.dai_settings(CUSTOMER).unwrap());
        assert!(fresh.sites_in_use(&store).unwrap().multi_site);
        assert!(fresh.sites_in_use(&store).unwrap().single_site.is_none());
    }
}
