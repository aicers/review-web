//! The unknown fingerprints of each customer: the DHCP and TCP SYN
//! fingerprints the applied classification pack does not match, the
//! operator labels that classify every device with one, and their export.

use std::cmp::Reverse;

use async_graphql::{
    Context, Enum, InputObject, Object, Result, SimpleObject, StringNumber, Union,
    connection::{Connection, EmptyFields, OpaqueCursor},
    types::ID,
};
use review_database as db;
use serde::Deserialize;

use super::classification::{DaiDeviceType, DaiOsFamily};
use super::device::{DaiTotalCount, PageRequest};
use super::{
    ProductVersion, accessible_customer, dai_refusal, parse_fingerprint_hash, request_time,
    timestamp, writable_customer,
};
use crate::graphql::{Role, RoleGuard, query_with_constraints, timestamp::Timestamp};

/// The format number of the first line of an export.
const EXPORT_FORMAT: u32 = 1;

/// The kind of a fingerprint.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "review_database::DaiFingerprintKind")]
pub(super) enum DaiFingerprintKind {
    /// A DHCP client fingerprint: the parameter request list and the vendor
    /// class identifier.
    Dhcp,
    /// A TCP SYN fingerprint.
    Syn,
}

/// A fingerprint to select devices by.
#[derive(InputObject)]
pub(super) struct DaiFingerprintInput {
    pub(super) kind: DaiFingerprintKind,
    /// 64 lowercase hexadecimal digits.
    pub(super) fingerprint_hash: String,
}

impl DaiFingerprintInput {
    /// Returns the kind and the checked hash.
    pub(super) fn parse(self) -> Result<(db::DaiFingerprintKind, String), String> {
        Ok((
            self.kind.into(),
            parse_fingerprint_hash(&self.fingerprint_hash, "fingerprintHash")?,
        ))
    }
}

#[derive(Default)]
pub(super) struct DaiFingerprintQuery;

#[Object]
impl DaiFingerprintQuery {
    /// The customer's unknown fingerprints: the DHCP and SYN fingerprints
    /// of its devices that the applied classification pack does not match,
    /// and every labelled fingerprint, also one the pack matches or no
    /// device has.
    ///
    /// `kind` absent lists both kinds. `labeled` selects the labelled
    /// (`true`) or the unlabelled (`false`) ones; absent lists both. Pages
    /// go forward only, most devices first, then by kind and hash.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn dai_unknown_fingerprints(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        kind: Option<DaiFingerprintKind>,
        labeled: Option<bool>,
        after: Option<String>,
        first: Option<i32>,
    ) -> Result<Connection<OpaqueCursor<Vec<u8>>, DaiUnknownFingerprint, DaiTotalCount, EmptyFields>>
    {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        query_with_constraints(
            after,
            None,
            first,
            None,
            |after, before, first, last| async move {
                let request = PageRequest::new(after, before, first, last);
                let from = request.from.as_deref().map(page_key).transpose()?;
                let store = crate::graphql::get_store(ctx)?;
                let page = store
                    .dai_unknown_fingerprints(
                        customer_id,
                        kind.map(Into::into),
                        labeled,
                        &request.with_key(from),
                    )
                    .map_err(dai_refusal)?;
                Ok::<_, async_graphql::Error>(request.connection(
                    page,
                    |row| cursor(row.devices, row.kind, &row.fingerprint_hash),
                    DaiUnknownFingerprint,
                ))
            },
        )
        .await
    }

    /// Returns the text of a JSON Lines file of the customer's unknown
    /// fingerprints, for the caller to save; every line ends with a newline.
    ///
    /// The first line is `{ format, exported_at, product_version,
    /// pack_version }`: the format `1`, the time of the request in RFC 3339
    /// UTC, the version of this product, and the applied classification
    /// pack's version as `YYYYMMDD.N`, null without one. Each further line
    /// is one fingerprint of the list, in list order: `{ kind, fingerprint,
    /// fingerprint_hash, devices, first_seen, last_seen }` and, for a
    /// labelled one, `label` with the label's set classification fields. No
    /// line holds a memo, an address, a device or a customer.
    ///
    /// Only System Administrators and Security Administrators may call it,
    /// as its content leaves the installation.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn dai_unknown_fingerprint_export(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
    ) -> Result<String> {
        let customer_id = accessible_customer(ctx, &customer_id)?;
        let now = request_time(ctx)?;
        let product_version = &ctx.data::<ProductVersion>()?.0;
        let export = {
            let store = crate::graphql::get_store(ctx)?;
            store
                .export_dai_unknown_fingerprints(customer_id)
                .map_err(dai_refusal)?
        };
        let exported_at = jiff::Timestamp::from_nanosecond(i128::from(now))
            .expect("every i64 of nanoseconds, years 1677 to 2262, is within jiff's range");
        let header = serde_json::json!({
            "format": EXPORT_FORMAT,
            "exported_at": exported_at.to_string(),
            "product_version": product_version,
            "pack_version": export.pack_version.map(|version| version.to_string()),
        });
        let mut text = line(&header)?;
        for row in &export.rows {
            text.push_str(&line(row)?);
        }
        Ok(text)
    }
}

#[derive(Default)]
pub(super) struct DaiFingerprintMutation;

#[Object]
impl DaiFingerprintMutation {
    /// Sets the label of the customer's fingerprint, replacing the whole
    /// previous label, and returns `true` once every device with the
    /// fingerprint has its new classification.
    ///
    /// The label classifies every device with the fingerprint. A device's
    /// own override comes first: for the type and the vendor field by field,
    /// and for the OS fields as a whole, so with an override that sets an OS
    /// family or name no label decides an OS field. Labels come before the
    /// classification pack. A labelled fingerprint stays in the list also
    /// when the pack matches it or no device has it.
    ///
    /// A fingerprint not in the list is refused with `UNKNOWN_DAI_FINGERPRINT`.
    /// A label that sets no field other than the memo, a name, version or
    /// vendor not in the applied pack, a family other than the name's, and a
    /// version without a name or not one of the name's, are refused with
    /// `INVALID_DAI_CLASSIFICATION`. Refused with
    /// `CUSTOMER_DELETION_IN_PROGRESS` during customer data deletion.
    /// Refusals write nothing.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_fingerprint_label(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        kind: DaiFingerprintKind,
        fingerprint_hash: String,
        label: DaiFingerprintLabelInput,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let hash = parse_fingerprint_hash(&fingerprint_hash, "fingerprintHash")?;
        let (fields, memo) = label.into_parts();
        store
            .set_dai_fingerprint_label(customer_id, kind.into(), &hash, &fields, &memo)
            .map_err(dai_refusal)?;
        Ok(true)
    }

    /// Removes the label of the customer's fingerprint, and returns `true`
    /// once every device with the fingerprint has its new classification.
    ///
    /// Each device's values are chosen again from what is left: its
    /// override, the label of another of its fingerprints, and the
    /// classification pack; a field none of them gives is empty. A
    /// fingerprint the pack matches or no device has leaves the list.
    /// Removing the label of a listed fingerprint that has none changes
    /// nothing.
    ///
    /// A fingerprint not in the list is refused with `UNKNOWN_DAI_FINGERPRINT`.
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` during customer data
    /// deletion. Refusals write nothing.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_dai_fingerprint_label(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        kind: DaiFingerprintKind,
        fingerprint_hash: String,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let hash = parse_fingerprint_hash(&fingerprint_hash, "fingerprintHash")?;
        store
            .remove_dai_fingerprint_label(customer_id, kind.into(), &hash)
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

/// Returns `value` as one line of JSON ending with a newline.
fn line<T: serde::Serialize>(value: &T) -> Result<String> {
    let mut text = serde_json::to_string(value).map_err(|_| "encoding an export line failed")?;
    text.push('\n');
    Ok(text)
}

/// Returns the cursor of the fingerprint `hash` of `kind` that `devices`
/// devices have.
fn cursor(devices: usize, kind: db::DaiFingerprintKind, hash: &str) -> Vec<u8> {
    serde_json::to_vec(&(devices, kind, hash))
        .expect("a tuple of a number, a unit variant and a string serializes")
}

/// Returns the list position a cursor holds.
fn page_key(cursor: &[u8]) -> Result<db::DaiFingerprintPageKey> {
    let (devices, kind, hash): (usize, db::DaiFingerprintKind, String) =
        serde_json::from_slice(cursor).map_err(|_| "invalid cursor")?;
    Ok((Reverse(devices), kind, hash))
}

/// A fingerprint of the customer's devices that the applied classification
/// pack does not match, or a labelled one.
pub(super) struct DaiUnknownFingerprint(db::DaiUnknownFingerprint);

/// A fingerprint of the customer's devices that the applied classification
/// pack does not match, or a labelled one.
#[Object]
impl DaiUnknownFingerprint {
    async fn kind(&self) -> DaiFingerprintKind {
        self.0.kind.into()
    }

    /// The lowercase hexadecimal SHA-256 that names the fingerprint.
    async fn fingerprint_hash(&self) -> &str {
        &self.0.fingerprint_hash
    }

    /// The values that make the fingerprint.
    async fn fingerprint(&self) -> Result<DaiFingerprintValue> {
        let value = self.0.fingerprint.clone();
        // The message does not repeat the value.
        let invalid = |_| "a stored fingerprint value does not have the form of its kind";
        Ok(match self.0.kind {
            db::DaiFingerprintKind::Dhcp => {
                DaiFingerprintValue::Dhcp(serde_json::from_value(value).map_err(invalid)?)
            }
            db::DaiFingerprintKind::Syn => {
                DaiFingerprintValue::Syn(serde_json::from_value(value).map_err(invalid)?)
            }
        })
    }

    /// The number of devices that have the fingerprint now.
    async fn devices(&self) -> StringNumber<usize> {
        StringNumber(self.0.devices)
    }

    /// The UTC date, `YYYY-MM-DD`, the fingerprint was first seen on a
    /// device that has it.
    async fn first_seen(&self) -> &str {
        &self.0.first_seen
    }

    /// The UTC date, `YYYY-MM-DD`, the fingerprint was last seen on a device
    /// that has it.
    async fn last_seen(&self) -> &str {
        &self.0.last_seen
    }

    /// The operator's label; null when not labelled.
    async fn label(&self) -> Option<DaiFingerprintLabel<'_>> {
        self.0.label.as_ref().map(DaiFingerprintLabel)
    }

    /// Whether the applied classification pack matches the fingerprint now.
    async fn matched_by_pack(&self) -> bool {
        self.0.matched_by_pack
    }
}

/// The values that make a fingerprint.
#[derive(Union)]
enum DaiFingerprintValue {
    Dhcp(DaiDhcpFingerprintValue),
    Syn(DaiSynFingerprintValue),
}

/// The values of a DHCP fingerprint.
#[derive(Deserialize, SimpleObject)]
pub(super) struct DaiDhcpFingerprintValue {
    /// The parameter request list, option 55, in order.
    param_req_list: Vec<u8>,
    /// The vendor class identifier, option 60, as UTF-8 text or else
    /// lowercase hexadecimal; null when empty.
    class_id: Option<String>,
}

/// The values of a TCP SYN fingerprint.
#[derive(Deserialize, SimpleObject)]
struct DaiSynFingerprintValue {
    /// The initial IP TTL: 64, 128 or 255.
    ttl: u8,
    /// Whether the don't-fragment flag is set.
    df: bool,
    window: u16,
    window_scale: Option<u8>,
    mss: Option<u16>,
    /// The TCP option kind numbers, in order.
    options: Vec<u8>,
}

/// An operator's label of a fingerprint.
struct DaiFingerprintLabel<'a>(&'a db::DaiFingerprintLabel);

/// An operator's label of a fingerprint, which classifies every device
/// with the fingerprint.
#[Object]
impl DaiFingerprintLabel<'_> {
    async fn device_type(&self) -> Option<DaiDeviceType> {
        self.0.fields.device_type.map(Into::into)
    }

    /// With a set name, the family of the name, also when the input left it
    /// out.
    async fn os_family(&self) -> Option<DaiOsFamily> {
        self.0.fields.os_family.map(Into::into)
    }

    async fn os_name(&self) -> Option<&str> {
        self.0.fields.os_name.as_deref()
    }

    async fn os_version(&self) -> Option<&str> {
        self.0.fields.os_version.as_deref()
    }

    async fn vendor(&self) -> Option<&str> {
        self.0.fields.vendor.as_deref()
    }

    async fn memo(&self) -> &str {
        &self.0.memo
    }

    /// When the label's fields were set: a change of the memo alone keeps
    /// the time.
    async fn labeled_at(&self) -> Timestamp {
        timestamp(self.0.set_at)
    }
}

/// A fingerprint label to set. Absent and null fields are unset. At least one
/// field other than `memo` is set. Names, versions and vendors must be in the
/// applied pack; a version requires its OS name and must belong to it; a
/// given family must match that name.
#[derive(InputObject)]
struct DaiFingerprintLabelInput {
    device_type: Option<DaiDeviceType>,
    os_family: Option<DaiOsFamily>,
    os_name: Option<String>,
    os_version: Option<String>,
    vendor: Option<String>,
    /// Absent is the empty text.
    memo: Option<String>,
}

impl DaiFingerprintLabelInput {
    /// Returns the label's fields and its memo.
    fn into_parts(self) -> (db::DaiFingerprintLabelFields, String) {
        (
            db::DaiFingerprintLabelFields {
                device_type: self.device_type.map(Into::into),
                os_family: self.os_family.map(Into::into),
                os_name: self.os_name,
                os_version: self.os_version,
                vendor: self.vendor,
            },
            self.memo.unwrap_or_default(),
        )
    }
}
