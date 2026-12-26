//! The operator device operations: import, merge, split, state change and
//! service removal.

use std::net::Ipv4Addr;

use async_graphql::{Context, Enum, InputObject, Object, Result, StringNumber, types::ID};
use review_database::{
    DaiActivityChange, DaiCriticality, DaiIdentifier, DaiImportOutcome, DaiImportRow,
    DaiImportRowError, DaiResolveItem, DaiResolveItemError, DaiResolveOptions, DaiResolveWhen,
    DaiValueChange, Store,
};

use super::classification::DaiOperatorClassificationInput;
use super::context::DaiMergeContextInput;
use super::device::DaiIdentifierKind;
use super::unechoed::Unechoed;
use super::{
    DaiActivity, DaiVerdict, dai_refusal, parse_device_id, parse_ip, request_time,
    writable_customer,
};
use crate::graphql::{Role, RoleGuard};

/// The character between two tags in the text of an import row.
const TAG_SEPARATOR: char = ';';

#[derive(Default)]
pub(super) struct DaiOperatorMutation;

#[Object]
impl DaiOperatorMutation {
    /// Replaces the entire device override, or removes it with an empty input.
    /// Only System Administrators and Security Administrators belonging to the customer may call it.
    /// Values are passed unchanged; duplicate roles count once. Old device ids are followed.
    /// Requires the device version read by the caller: stale writes fail with `STALE_VERSION`
    /// and `storedVersion` as a decimal string. Invalid vocabulary, OS relationships or roles fail with
    /// `INVALID_DAI_CLASSIFICATION` and the store's reason. Refusals write nothing.
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` during customer data deletion.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_device_classification(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        version: StringNumber<u64>,
        input: DaiOperatorClassificationInput,
    ) -> Result<bool> {
        let (customer, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let device = parse_device_id(&device_id)?;
        store
            .set_dai_device_classification(customer, device, version.0, &input.into())
            .map_err(dai_refusal)?;
        Ok(true)
    }

    /// Imports operator device rows, and returns one result per row, in
    /// input order.
    ///
    /// Rows apply in order, each seeing the earlier ones. A row whose asset id
    /// a device holds replaces that device's name, MACs and fixed IPs with the
    /// row's (`UPDATED`); else a row whose MACs belong to one observed device
    /// without an asset id attaches the asset id to it, then sets the values
    /// (`ATTACHED`); else a new device holding the asset id is created
    /// (`CREATED`). The tags, owner, criticality and note of the device are
    /// kept where the row has none or null, cleared where it has an empty one,
    /// and else replaced. A MAC the row does not have stays on the device if
    /// one of its endpoints reported it in the last 30 days. A refused row
    /// (`ERROR`) writes nothing, and the other rows are written. A fixed IP
    /// without `site` is at the customer's one site in use; for a multi-site
    /// customer it is a row error. A row that changes the holder of a machine
    /// account deletes the identifier conflict over that account. More than
    /// 10,000 rows refuse the whole call, and nothing is written.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn import_dai_devices(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        rows: Vec<DaiImportRowInput>,
    ) -> Result<Vec<DaiImportResult>> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let site_in_use = if rows.len() <= review_database::DAI_IMPORT_MAX_ROWS
            && rows
                .iter()
                .any(|row| row.fixed_ips.iter().any(|ip| ip.site.is_none()))
        {
            site_in_use(&store, customer_id, request_time(ctx)?)?
        } else {
            SiteInUse::None
        };
        let mut rows_at_unstored = Vec::with_capacity(rows.len());
        let (rows, parse_errors): (Vec<DaiImportRow>, Vec<Option<ParsedRowError>>) = rows
            .into_iter()
            .map(|row| match row.parse(&site_in_use) {
                Ok((row, at_unstored)) => {
                    rows_at_unstored.push(at_unstored);
                    (row, None)
                }
                Err(mut error) => {
                    rows_at_unstored.push(Vec::new());
                    (
                        placeholder(&error.asset_id, error.machine_account.take()),
                        Some(error),
                    )
                }
            })
            .unzip();
        let between_steps = || {
            #[cfg(test)]
            if let Some(BetweenImportSteps(hook)) = ctx.data_opt::<BetweenImportSteps>() {
                hook();
            }
        };
        let outcomes = if matches!(site_in_use, SiteInUse::Unstored) {
            import_at_unstored_default(&store, customer_id, rows, rows_at_unstored, &between_steps)?
        } else {
            store
                .import_dai_devices(customer_id, &rows)
                .map_err(dai_refusal)?
        };
        if outcomes.len() != parse_errors.len() {
            return Err("review-database answered a different number of rows".into());
        }
        Ok(parse_errors
            .into_iter()
            .zip(outcomes)
            .map(|(parse_error, outcome)| DaiImportResult::new(parse_error, outcome))
            .collect())
    }

    /// Merges the devices `others` into `survivor`, and returns the
    /// survivor's id.
    ///
    /// The survivor takes the others' bindings, identifiers, names,
    /// services, software strings and fixed IPs, the others are removed, and
    /// their ids become aliases of the survivor. Merging devices with
    /// different asset ids, or the survivor into itself, is refused. Old ids
    /// are followed to the current devices.
    /// The survivor keeps its own override type, vendor and OS fields, taking an absorbed
    /// type or vendor only where unset, and its OS fields together only where no OS field
    /// is set. Added and removed roles are united; the survivor wins a clash.
    /// The survivor becomes the owner of the shared IPs the others owned.
    /// An identifier conflict that names one of the others names the survivor
    /// instead, and is deleted if that leaves it one device, unless it named
    /// only one before.
    ///
    /// The duplicate candidate of the merged devices is deleted. Other pairs
    /// of an absorbed device go to the survivor; where two become one, a
    /// dismissal is kept.
    ///
    /// A tag set, owner, criticality or memo given in `context` is used
    /// whatever the devices have; the tags are the whole set the survivor
    /// will have. Without a choice, the survivor gets the tags of all the
    /// devices, and each other value from the devices that have one. The
    /// merge is refused with `CONTEXT_CHOICE_REQUIRED` if these differ in
    /// their owner, criticality or memo, the `fields` extension listing those
    /// of `owner`, `criticality` and `memo` that need a choice; and else with
    /// `TAG_LIMIT_EXCEEDED` if the survivor would have more than 20 tags. A
    /// value over its limit is refused with `TAG_TOO_LONG` or
    /// `OWNER_TOO_LONG`. Refusals write nothing. The values an absorbed
    /// device had stay in the change history.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn merge_dai_devices(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        survivor: ID,
        others: Vec<ID>,
        context: Option<Unechoed<DaiMergeContextInput>>,
    ) -> Result<ID> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let survivor = parse_device_id(&survivor)?;
        let others = others
            .iter()
            .map(|other| parse_device_id(other))
            .collect::<Result<Vec<_>>>()?;
        let choices = context.map_or_default(|context| context.0.into());
        let survivor = store
            .merge_dai_devices(customer_id, survivor, &others, &choices)
            .map_err(dai_refusal)?;
        Ok(ID(survivor.to_string()))
    }

    /// Moves the identifiers `identifiers` of the device `deviceId`, and the
    /// bindings whose evidence identifier is one of them, to a new device,
    /// and returns the new device's id.
    ///
    /// An `ENDPOINT_ID` can be chosen to move an endpoint. The hardware
    /// identifiers of the endpoint, `MACHINE_ID_HASH` and `SMBIOS`, go with
    /// it, unless another endpoint that stays has them too.
    ///
    /// Choosing no identifier, one the device does not hold, or identifiers
    /// that, with those that go along, are all the device holds, is refused.
    /// An old id is followed to the current device. The two devices are never
    /// merged automatically from then on. The override stays on the original
    /// device, and so do the ownership of its shared IPs and its tags, owner,
    /// criticality and memo. The identifier conflicts over the machine
    /// accounts and the hardware identifiers that move are deleted.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn split_dai_device(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        identifiers: Vec<DaiIdentifierInput>,
    ) -> Result<ID> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let device = parse_device_id(&device_id)?;
        let identifiers: Vec<DaiIdentifier> = identifiers
            .into_iter()
            .map(|identifier| DaiIdentifier {
                kind: identifier.kind.into(),
                value: identifier.value,
            })
            .collect();
        let new = store
            .split_dai_device(customer_id, device, &identifiers)
            .map_err(dai_refusal)?;
        Ok(ID(new.to_string()))
    }

    /// Sets the verdict, the activity, or both, of each of up to 1,000
    /// devices, and returns `true`.
    ///
    /// At least one of `verdict` and `activity` is given, and `NOT_SEEN`,
    /// which only retention sets, is not accepted. Each device whose state
    /// changes gets one change history entry; bindings and resolve answers
    /// do not change. An unknown id refuses the whole call. Old ids are
    /// followed to the current devices.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn set_dai_device_states(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_ids: Vec<ID>,
        verdict: Option<DaiVerdict>,
        activity: Option<DaiActivity>,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        if verdict.is_none() && activity.is_none() {
            return Err("give at least one of verdict and activity".into());
        }
        let activity = match activity {
            None => None,
            Some(DaiActivity::Active) => Some(DaiActivityChange::Active),
            Some(DaiActivity::Hidden) => Some(DaiActivityChange::Hidden),
            Some(DaiActivity::NotSeen) => {
                return Err("activity NOT_SEEN is set by retention only".into());
            }
        };
        let devices = device_ids
            .iter()
            .map(|device| parse_device_id(device))
            .collect::<Result<Vec<_>>>()?;
        store
            .set_dai_device_states(customer_id, &devices, verdict.map(Into::into), activity)
            .map_err(dai_refusal)?;
        Ok(true)
    }

    /// Marks the service of the device `deviceId` on `port` of the IP
    /// protocol number `protocol` as removed by an operator, and returns
    /// `true`.
    ///
    /// The service stays in the device's detail with the removed flag, and
    /// the device's version rises if removal changes its classification. An
    /// old id is followed to the current device.
    ///
    /// Refused with `CUSTOMER_DELETION_IN_PROGRESS` while a data deletion of
    /// the customer is unfinished.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn remove_dai_service(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        device_id: ID,
        port: u16,
        protocol: u8,
    ) -> Result<bool> {
        let (customer_id, _lock, store) = writable_customer(ctx, &customer_id).await?;
        let device = parse_device_id(&device_id)?;
        store
            .remove_dai_service(customer_id, device, port, protocol)
            .map_err(dai_refusal)?;
        Ok(true)
    }
}

/// A test's hook that an import at the unstored default site runs between
/// its steps, once the default site is stored.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct BetweenImportSteps(pub(super) std::sync::Arc<dyn Fn() + Send + Sync>);

/// The site a fixed IP without a site token is at.
enum SiteInUse {
    /// The customer's one site in use.
    One(String),
    /// The customer's one site in use is its default site, which is not
    /// stored yet.
    Unstored,
    /// The customer is multi-site, so a fixed IP needs a site token.
    MultiSite,
    /// No row needs it.
    None,
}

/// Returns the customer's one site in use, writing nothing.
///
/// The site is the one review-database resolves an item without a site
/// token at: the site holding the customer's sensors, or the default site
/// if none does. A multi-site customer, whose sensors fall in two or more
/// sites, has none.
fn site_in_use(store: &Store, customer_id: u32, now: i64) -> Result<SiteInUse> {
    let probe = DaiResolveItem {
        site: None,
        sensors: Vec::new(),
        channels: Vec::new(),
        ip: Ipv4Addr::UNSPECIFIED.into(),
        when: DaiResolveWhen::At(now),
    };
    let answer = store
        .dai_resolve(
            customer_id,
            std::slice::from_ref(&probe),
            DaiResolveOptions::default(),
            now,
        )
        .map_err(dai_refusal)?
        .into_iter()
        .next()
        .ok_or("review-database answered no item")?;
    match answer {
        Ok(answer) => Ok(SiteInUse::One(answer.site)),
        Err(DaiResolveItemError::SiteRequired) => Ok(SiteInUse::MultiSite),
        Err(DaiResolveItemError::NoSite) => Ok(SiteInUse::Unstored),
        Err(error) => Err(error.to_string().into()),
    }
}

/// Imports `rows` for a customer whose default site is not stored, and
/// returns one outcome per row, in input order.
///
/// `at_unstored` gives, for each row, the positions of its fixed IPs at the
/// unstored default site. Such a row needs the default site stored before
/// review-database can write it, but storing it for a row that is then
/// refused would write for an error row, and review-database refuses a row
/// for an unknown site before it checks the row's asset id and MACs, and
/// removes no default site. So the rows are imported in order, and the
/// first row with such a fixed IP that review-database would accept is
/// written in two steps: first without those fixed IPs, which writes
/// nothing if the row is refused; then, only once that is written, the
/// default site is stored and the whole row is imported again, now
/// updating the device it wrote. Each row of a step sees every earlier row
/// written. A row before it is refused for whatever review-database finds,
/// as it would be with the site stored, since no fixed IP can be held at a
/// site that does not exist. The rows after it go at the stored site.
///
/// The caller holds the [`DaiWritesLock`](super::DaiWritesLock) across all
/// the steps, so no other DAI write through this API, such as another
/// import fixing the same IP, lands between them, and the second step
/// refuses the row for nothing the first did not: the default site is stored
/// and the row's device holds its asset id and MACs. The observations
/// applied meanwhile neither fix an IP nor take a MAC from the device that
/// holds it. The row so written gets two versions and two change entries
/// rather than one.
///
/// `between_steps` runs once the default site is stored, before the row is
/// imported again.
fn import_at_unstored_default(
    store: &Store,
    customer_id: u32,
    rows: Vec<DaiImportRow>,
    at_unstored: Vec<Vec<usize>>,
    between_steps: &dyn Fn(),
) -> Result<Vec<DaiImportOutcome>> {
    let mut outcomes = Vec::with_capacity(rows.len());
    // The placeholders of the rows imported so far, then the rows to import
    // next, so each row sees the asset ids of the rows before it.
    let mut request = Vec::with_capacity(rows.len());
    let mut done = 0;
    let mut default_site: Option<String> = None;
    for (mut row, at) in rows.into_iter().zip(at_unstored) {
        if at.is_empty() {
            request.push(row);
            continue;
        }
        if let Some(token) = &default_site {
            put_site(&mut row, &at, token);
            request.push(row);
            continue;
        }
        outcomes.extend(import_from(store, customer_id, &mut request, done)?);
        done = request.len();
        let mut without = row.clone();
        without.fixed_ips = std::mem::take(&mut without.fixed_ips)
            .into_iter()
            .enumerate()
            .filter_map(|(index, fixed)| (!at.contains(&index)).then_some(fixed))
            .collect();
        request.push(without);
        let first = last_outcome(import_from(store, customer_id, &mut request, done)?)?;
        if matches!(first, DaiImportOutcome::Error(_)) {
            outcomes.push(first);
            done = request.len();
            continue;
        }
        // The row is written; it is imported again whole, in place of the
        // placeholder that would refuse it for its own asset id.
        request.pop();
        let token = store
            .ensure_default_site(customer_id)
            .map_err(dai_refusal)?;
        put_site(&mut row, &at, &token);
        default_site = Some(token);
        between_steps();
        request.push(row);
        let second = last_outcome(import_from(store, customer_id, &mut request, done)?)?;
        outcomes.push(match second {
            DaiImportOutcome::Error(_) => second,
            _ => first,
        });
        done = request.len();
    }
    outcomes.extend(import_from(store, customer_id, &mut request, done)?);
    Ok(outcomes)
}

/// Imports the rows of `request`, returns the outcomes of those from `done`
/// on, and puts each of them in its placeholder's place; the rows before
/// `done` are placeholders already, which write nothing.
fn import_from(
    store: &Store,
    customer_id: u32,
    request: &mut [DaiImportRow],
    done: usize,
) -> Result<Vec<DaiImportOutcome>> {
    if done >= request.len() {
        return Ok(Vec::new());
    }
    let outcomes = store
        .import_dai_devices(customer_id, request)
        .map_err(dai_refusal)?;
    if outcomes.len() != request.len() {
        return Err("review-database answered a different number of rows".into());
    }
    for row in request.iter_mut().skip(done) {
        *row = placeholder(
            &std::mem::take(&mut row.asset_id),
            row.machine_account.take(),
        );
    }
    Ok(outcomes.into_iter().skip(done).collect())
}

/// Returns the one outcome an import of one row answered.
fn last_outcome(outcomes: Vec<DaiImportOutcome>) -> Result<DaiImportOutcome> {
    Ok(outcomes
        .into_iter()
        .last()
        .ok_or("review-database answered no row")?)
}

/// Puts `token` as the site of the fixed IPs of `row` at the positions `at`.
fn put_site(row: &mut DaiImportRow, at: &[usize], token: &str) {
    for &index in at {
        if let Some((site, _)) = row.fixed_ips.get_mut(index) {
            token.clone_into(site);
        }
    }
}

/// Returns the row review-database is given in place of a row this layer
/// refused or one already imported: one it is sure to refuse, for an empty or
/// repeated asset id or else for its MAC, writing nothing, and that still
/// takes the row's place in the request, so a later row repeating its asset
/// id or machine account is refused as such.
fn placeholder(asset_id: &str, machine_account: Option<String>) -> DaiImportRow {
    DaiImportRow {
        asset_id: asset_id.to_string(),
        machine_account,
        macs: vec![Vec::new()],
        ..DaiImportRow::default()
    }
}

/// A row of an operator device import.
#[derive(InputObject)]
struct DaiImportRowInput {
    /// The machine account to set; null or empty preserves current marks.
    machine_account: Option<String>,
    /// The operator asset id; required, and unique within the customer.
    asset_id: String,
    /// The operator name; null or empty for none.
    name: Option<String>,
    /// The MAC addresses, as `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or
    /// `aabb.ccdd.eeff`, in any case.
    macs: Vec<String>,
    /// The fixed IPs.
    fixed_ips: Vec<DaiFixedIpInput>,
    /// The note; null keeps the stored one, and an empty one clears it.
    note: Option<Unechoed<String>>,
    /// The tags, separated by semicolons, blank ones being ignored: at most
    /// 20 of at most 64 characters each. Null keeps the stored ones; a text
    /// without a tag clears them.
    tags: Option<Unechoed<String>>,
    /// The person in charge, at most 128 characters without the surrounding
    /// whitespace; null keeps the stored one, and an empty one clears it.
    owner: Option<Unechoed<String>>,
    /// `critical`, `normal` or `low`, ignoring case and surrounding
    /// whitespace; null keeps the stored one, and an empty one clears it.
    criticality: Option<Unechoed<String>>,
}

impl DaiImportRowInput {
    /// Returns the row review-database takes, with the positions of its
    /// fixed IPs at the unstored default site, whose site is left empty
    /// until that site is stored, or the row's parse error.
    fn parse(self, site_in_use: &SiteInUse) -> Result<(DaiImportRow, Vec<usize>), ParsedRowError> {
        let refuse = |reason, message| ParsedRowError {
            asset_id: self.asset_id.clone(),
            machine_account: self.machine_account.clone(),
            reason,
            message,
        };
        let mut macs = Vec::with_capacity(self.macs.len());
        for mac in &self.macs {
            macs.push(parse_mac(mac).ok_or_else(|| {
                refuse(
                    DaiImportErrorReason::InvalidMac,
                    format!("{mac:?} is not a MAC address"),
                )
            })?);
        }
        let mut fixed_ips = Vec::with_capacity(self.fixed_ips.len());
        let mut at_unstored = Vec::new();
        for fixed in &self.fixed_ips {
            let ip = parse_ip(&fixed.ip, "fixed IP")
                .map_err(|message| refuse(DaiImportErrorReason::InvalidIp, message))?;
            let site = match (&fixed.site, site_in_use) {
                (Some(site), _) | (None, SiteInUse::One(site)) => site.clone(),
                (None, SiteInUse::Unstored) => {
                    at_unstored.push(fixed_ips.len());
                    String::new()
                }
                (None, _) => {
                    return Err(refuse(
                        DaiImportErrorReason::SiteRequired,
                        format!("the customer is multi-site, so fixed IP {ip} needs a site token"),
                    ));
                }
            };
            fixed_ips.push((site, ip));
        }
        let criticality = parse_criticality(self.criticality.as_ref().map(|text| text.0.as_str()))
            .ok_or_else(|| {
                refuse(
                    DaiImportErrorReason::InvalidCriticality,
                    "the criticality is not critical, normal or low".to_string(),
                )
            })?;
        let row = DaiImportRow {
            asset_id: self.asset_id,
            name: self.name,
            macs,
            fixed_ips,
            tags: self
                .tags
                .map(|tags| tags.0.split(TAG_SEPARATOR).map(str::to_string).collect()),
            owner: self.owner.map(|owner| owner.0),
            criticality,
            memo: self.note.map(|note| note.0),
            machine_account: self.machine_account,
        };
        Ok((row, at_unstored))
    }
}

/// Returns the change the criticality `text` of an import row makes, or
/// `None` if it is not a criticality.
fn parse_criticality(text: Option<&str>) -> Option<DaiValueChange<DaiCriticality>> {
    let Some(text) = text.map(str::trim) else {
        return Some(DaiValueChange::Keep);
    };
    if text.is_empty() {
        return Some(DaiValueChange::Clear);
    }
    text.to_ascii_lowercase()
        .parse()
        .ok()
        .map(DaiValueChange::Set)
}

/// Returns the 6 bytes of `text`, a MAC address as `aa:bb:cc:dd:ee:ff`,
/// `aa-bb-cc-dd-ee-ff` or `aabb.ccdd.eeff`, in any case.
fn parse_mac(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    let groups: Vec<&str> = if text.contains(':') {
        text.split(':').collect()
    } else if text.contains('-') {
        text.split('-').collect()
    } else {
        text.split('.').collect()
    };
    let group_len = match groups.len() {
        6 => 2,
        3 => 4,
        _ => return None,
    };
    if text.contains('.') != (group_len == 4) {
        return None;
    }
    let mut bytes = Vec::with_capacity(6);
    for group in groups {
        if group.len() != group_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        for pair in group.as_bytes().chunks(2) {
            let pair = std::str::from_utf8(pair).ok()?;
            bytes.push(u8::from_str_radix(pair, 16).ok()?);
        }
    }
    Some(bytes)
}

/// A fixed IP of an import row.
#[derive(InputObject)]
struct DaiFixedIpInput {
    /// The site token; null for the customer's one site in use, which a
    /// multi-site customer does not have.
    site: Option<String>,
    /// The IP address.
    ip: String,
}

/// A strong identifier of a device to move.
#[derive(InputObject)]
struct DaiIdentifierInput {
    kind: DaiIdentifierKind,
    /// The value, in the form `daiDevice` lists it.
    value: String,
}

/// A row this layer could not parse.
struct ParsedRowError {
    machine_account: Option<String>,
    asset_id: String,
    reason: DaiImportErrorReason,
    message: String,
}

/// The outcome of one import row.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(name = "DaiImportOutcome")]
enum DaiImportOutcomeKind {
    /// A new device was created for the row.
    Created,
    /// The device holding the row's asset id was updated, or was already as
    /// the row says.
    Updated,
    /// The row's asset id was attached to the device holding its MACs.
    Attached,
    /// The row was refused and wrote nothing.
    Error,
}

/// Why an import row was refused.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
enum DaiImportErrorReason {
    InvalidMachineAccount,
    MachineAccountHeld,
    DuplicateMachineAccount,
    /// The asset id is empty.
    EmptyAssetId,
    /// An earlier row of the request has the asset id.
    DuplicateAssetId,
    /// A MAC does not parse, or is all `00`, all `FF` or a group address.
    InvalidMac,
    /// A fixed IP does not parse.
    InvalidIp,
    /// A fixed IP names a token that is not one of the customer's sites.
    UnknownSite,
    /// A fixed IP has no site token and the customer is multi-site.
    SiteRequired,
    /// The row's asset id and MACs name two or more devices; merge them
    /// first.
    MergeFirst,
    /// The row's asset id is new, but its MACs belong to a device with
    /// another asset id.
    AssetIdMismatch,
    /// A fixed IP of the row is fixed to another device.
    FixedIpHeld,
    /// The row has more than 20 different tags.
    TagLimitExceeded,
    /// A tag has more than 64 characters.
    TagTooLong,
    /// The owner has more than 128 characters.
    OwnerTooLong,
    /// The criticality is not `critical`, `normal` or `low`.
    InvalidCriticality,
}

/// The refusal of one import row.
struct DaiImportError {
    reason: DaiImportErrorReason,
    message: String,
    device_ids: Vec<ID>,
}

#[Object]
impl DaiImportError {
    async fn reason(&self) -> DaiImportErrorReason {
        self.reason
    }

    /// The cause, in words.
    async fn message(&self) -> &str {
        &self.message
    }

    /// The devices the refusal names: the devices to merge first, the device
    /// holding the row's MACs with another asset id, or the device a fixed
    /// IP is fixed to.
    async fn device_ids(&self) -> &[ID] {
        &self.device_ids
    }
}

impl From<DaiImportRowError> for DaiImportError {
    fn from(error: DaiImportRowError) -> Self {
        let message = error.to_string();
        let (reason, device_ids) = match error {
            DaiImportRowError::InvalidMachineAccount => {
                (DaiImportErrorReason::InvalidMachineAccount, Vec::new())
            }
            DaiImportRowError::DuplicateMachineAccount => {
                (DaiImportErrorReason::DuplicateMachineAccount, Vec::new())
            }
            DaiImportRowError::MachineAccountHeld { device } => (
                DaiImportErrorReason::MachineAccountHeld,
                vec![ID(device.to_string())],
            ),
            DaiImportRowError::EmptyAssetId => (DaiImportErrorReason::EmptyAssetId, Vec::new()),
            DaiImportRowError::DuplicateAssetId { .. } => {
                (DaiImportErrorReason::DuplicateAssetId, Vec::new())
            }
            DaiImportRowError::InvalidMac { .. } => (DaiImportErrorReason::InvalidMac, Vec::new()),
            DaiImportRowError::TooManyTags { .. } => {
                (DaiImportErrorReason::TagLimitExceeded, Vec::new())
            }
            DaiImportRowError::TagTooLong { .. } => (DaiImportErrorReason::TagTooLong, Vec::new()),
            DaiImportRowError::OwnerTooLong { .. } => {
                (DaiImportErrorReason::OwnerTooLong, Vec::new())
            }
            DaiImportRowError::UnknownSite { .. } => {
                (DaiImportErrorReason::UnknownSite, Vec::new())
            }
            DaiImportRowError::MergeFirst { devices } => (
                DaiImportErrorReason::MergeFirst,
                devices
                    .iter()
                    .map(|device| ID(device.to_string()))
                    .collect(),
            ),
            DaiImportRowError::FixedIpHeld { device, .. } => (
                DaiImportErrorReason::FixedIpHeld,
                vec![ID(device.to_string())],
            ),
            DaiImportRowError::AssetIdMismatch { device, .. } => (
                DaiImportErrorReason::AssetIdMismatch,
                vec![ID(device.to_string())],
            ),
        };
        Self {
            reason,
            message,
            device_ids,
        }
    }
}

/// The result of one import row.
struct DaiImportResult {
    outcome: DaiImportOutcomeKind,
    device_id: Option<ID>,
    error: Option<DaiImportError>,
}

impl DaiImportResult {
    /// Returns the result of a row from review-database's `outcome`, the
    /// row's own parse error taking the place of the refusal of its
    /// placeholder.
    fn new(parse_error: Option<ParsedRowError>, outcome: DaiImportOutcome) -> Self {
        let device = |outcome, device: String| Self {
            outcome,
            device_id: Some(ID(device)),
            error: None,
        };
        match outcome {
            DaiImportOutcome::Created { device: id } => {
                device(DaiImportOutcomeKind::Created, id.to_string())
            }
            DaiImportOutcome::Updated { device: id } => {
                device(DaiImportOutcomeKind::Updated, id.to_string())
            }
            DaiImportOutcome::Attached { device: id } => {
                device(DaiImportOutcomeKind::Attached, id.to_string())
            }
            DaiImportOutcome::Error(error) => {
                let error = match (parse_error, error) {
                    (Some(parsed), DaiImportRowError::InvalidMac { .. }) => DaiImportError {
                        reason: parsed.reason,
                        message: parsed.message,
                        device_ids: Vec::new(),
                    },
                    (_, error) => error.into(),
                };
                Self {
                    outcome: DaiImportOutcomeKind::Error,
                    device_id: None,
                    error: Some(error),
                }
            }
        }
    }
}

#[Object]
impl DaiImportResult {
    async fn outcome(&self) -> DaiImportOutcomeKind {
        self.outcome
    }

    /// The device the row created, updated or attached to; null for an
    /// error.
    async fn device_id(&self) -> Option<&ID> {
        self.device_id.as_ref()
    }

    /// Why the row was refused; null unless the outcome is `ERROR`.
    async fn error(&self) -> Option<&DaiImportError> {
        self.error.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_mac;

    #[test]
    fn a_mac_parses_in_each_accepted_form_and_case() {
        let mac = Some(vec![0xaa, 0xbb, 0xcc, 0x0d, 0xee, 0xff]);
        for text in [
            "aa:bb:cc:0d:ee:ff",
            "AA:BB:CC:0D:EE:FF",
            "aa-bb-cc-0d-ee-ff",
            "Aa-Bb-cC-0d-eE-Ff",
            "aabb.cc0d.eeff",
            "AABB.CC0D.EEFF",
        ] {
            assert_eq!(parse_mac(text), mac, "{text}");
        }
    }

    #[test]
    fn a_mac_in_another_form_does_not_parse() {
        for text in [
            "",
            "aabbcc0deeff",
            "aa:bb:cc:0d:ee",
            "aa:bb:cc:0d:ee:ff:00",
            "aa:bb-cc:0d:ee:ff",
            "aa:bb:cc:0d:ee:fg",
            "a:bb:cc:0d:ee:fff",
            "aabb.cc0d.eef",
            "aa.bb.cc.0d.ee.ff",
            "aab.bcc0d.eeff",
            "+a:bb:cc:0d:ee:ff",
        ] {
            assert_eq!(parse_mac(text), None, "{text}");
        }
    }
}
