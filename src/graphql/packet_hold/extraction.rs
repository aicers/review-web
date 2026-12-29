//! Stateless forwarding of sensor packet extraction requests.

use async_graphql::{Context, ErrorExtensions, ID, Object, Result, Value};
use futures::future::join_all;
use review_protocol::types as protocol;
use tokio::time::timeout;

use self::{
    input::{
        PacketExtractionInput, PacketExtractionJobInput, PacketPartUrlsInput, ids, job_id, widened,
    },
    output::{PacketExtractionReply, SensorPacketExtraction},
};
use super::{ANSWER_TIMEOUT, from_nanos, sensor_parts, storage_status::check_access};
use crate::{
    backend::{PacketStorageFailure, SharedAgentManager},
    graphql::{
        Role, RoleGuard, customer_access::check_customer_membership,
        customer_network::parse_customer_id, dai::object, get_store,
    },
};

mod input;
mod output;

/// Checks a signed part URL default without echoing it in a refusal.
pub(in crate::graphql) fn part_urls_default_is_valid(value: Value) -> bool {
    <PacketPartUrlsInput as async_graphql::ScalarType>::parse(value).is_ok()
}

const TIME_NOT_OWNED: &str = "PACKET_EXTRACTION_TIME_NOT_OWNED";

#[derive(Default)]
pub(in crate::graphql) struct PacketExtractionMutation;

#[Object]
impl PacketExtractionMutation {
    /// Starts sensor jobs, concurrently with 10 seconds per job, returning one
    /// entry per job in input order. An empty list returns an empty answer.
    /// Nothing is stored or retried. Values reach the sensor unchanged.
    ///
    /// System and Security Administrators may start jobs. A scoped caller gets
    /// `Forbidden` for another customer or an inaccessible sensor host.
    /// `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER` (with `sensor`) refuses a sensor
    /// outside the customer's applied profiles, of every role, for every caller.
    /// `CUSTOMER_DELETION_IN_PROGRESS` refuses an unfinished or stopped deletion.
    ///
    /// `PACKET_EXTRACTION_INVALID` names `field` and the job `id` (unless the ID
    /// is not a UUID) for duplicate IDs, 0 or more than 1,000 sessions, reversed
    /// times or ranges, mixed address families, out-of-range ports, VLANs or
    /// protocols, negative seconds, zero part size, or times or margins outside
    /// signed 64-bit nanoseconds since 1970. Wrong GraphQL types get ordinary
    /// GraphQL errors. Each refusal rejects the whole operation before any request.
    ///
    /// Each widened session or range must fit in one part of the sensor's time
    /// owned by the customer. Otherwise `PACKET_EXTRACTION_TIME_NOT_OWNED` names
    /// the first offending job by input order, with `id`, `sensor`, `field` and
    /// `parts` (the owned parts as `{start, end}`). Nothing is cut. Time before
    /// registration belongs to nobody. Additional IP fragments are not checked.
    ///
    /// A failed job does not affect others. After `NO_ANSWER` the sensor may
    /// have accepted the request. All requests may be repeated with the same ID;
    /// a second start of an existing job starts nothing new.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn start_packet_extractions(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        extractions: Vec<PacketExtractionInput>,
    ) -> Result<Vec<PacketExtractionReply>> {
        let uuids = ids(extractions.iter().map(|e| &e.id), "extractions")?;
        let sensors: Vec<_> = extractions.iter().map(|e| e.sensor.clone()).collect();
        let job_ids: Vec<_> = extractions.iter().map(|e| e.id.clone()).collect();
        let requests = extractions
            .into_iter()
            .zip(uuids)
            .enumerate()
            .map(|(i, (e, id))| e.request(id, i))
            .collect::<Result<Vec<_>>>()?;
        let customer = access(ctx, &customer_id, &sensors)?;
        check_times(ctx, customer, &sensors, &job_ids, &requests)?;
        let manager = ctx.data::<SharedAgentManager>()?;
        let answers = join_all(
            sensors
                .iter()
                .zip(&requests)
                .map(async |(sensor, request)| {
                    timeout(
                        ANSWER_TIMEOUT,
                        manager.start_packet_extraction(sensor, request),
                    )
                    .await
                    .unwrap_or(Err(PacketStorageFailure::NoAnswer))
                }),
        )
        .await;
        check_access(ctx, customer, &sensors)?;
        check_times(ctx, customer, &sensors, &job_ids, &requests)?;
        Ok(sensors
            .into_iter()
            .zip(job_ids)
            .zip(answers)
            .map(|((sensor, id), answer)| PacketExtractionReply::new(sensor, id, answer))
            .collect())
    }

    /// Uploads one sensor job to the store name and addresses, in their given
    /// order, with unchanged signed part URLs. Nothing is stored or retried.
    /// The sensor has 10 seconds to answer; after `NO_ANSWER` it may have accepted
    /// the request nevertheless. Repeating it replaces URLs for remaining parts.
    /// No URL is logged or returned, including for malformed `parts`.
    ///
    /// System and Security Administrators may upload. Scoped callers get
    /// `Forbidden` outside their customers or accessible hosts. Every caller
    /// gets `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER` with `sensor` outside the
    /// customer's applied profiles, and `CUSTOMER_DELETION_IN_PROGRESS` during
    /// an unfinished or stopped deletion. A malformed UUID gets
    /// `PACKET_EXTRACTION_INVALID` with `field` (`job.id`) and no `id`.
    /// Wrong GraphQL types and malformed parts get ordinary GraphQL errors.
    /// All refusals prevent the request. After a sensor moves, its earlier
    /// customer cannot upload a job even if it started it.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn upload_packet_extraction(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        job: PacketExtractionJobInput,
        store_name: String,
        store_addresses: Vec<String>,
        #[graphql(secret)] parts: PacketPartUrlsInput,
    ) -> Result<PacketExtractionReply> {
        let id = job_id(&job.id, "job.id")?;
        let sensors = [job.sensor.clone()];
        let customer = access(ctx, &customer_id, &sensors)?;
        let request = protocol::PacketUploadRequest {
            job_id: id,
            store: store_name,
            addresses: store_addresses,
            parts: parts.0,
        };
        let manager = ctx.data::<SharedAgentManager>()?;
        let answer = timeout(
            ANSWER_TIMEOUT,
            manager.upload_packet_extraction(&job.sensor, &request),
        )
        .await
        .unwrap_or(Err(PacketStorageFailure::NoAnswer));
        // A manager's error can contain its underlying HTTP error. Remove any
        // supplied signed URLs before converting it to a GraphQL failure.
        let answer = answer.map_err(|failure| match failure {
            PacketStorageFailure::Other(error) => {
                let mut message = format!("{error:#}");
                let mut urls: Vec<_> = request.parts.iter().map(|part| part.url.expose()).collect();
                urls.sort_unstable_by_key(|url| std::cmp::Reverse(url.len()));
                for url in urls {
                    if !url.is_empty() {
                        message = message.replace(url, "<redacted>");
                    }
                }
                PacketStorageFailure::Other(anyhow::anyhow!(message))
            }
            other => other,
        });
        check_access(ctx, customer, &sensors)?;
        Ok(PacketExtractionReply::new(job.sensor, job.id, answer))
    }

    /// Cancels and discards sensor jobs concurrently, with 10 seconds per job.
    /// Answers preserve input order, including several jobs on one sensor;
    /// an empty list returns an empty answer. Nothing is stored or retried.
    /// A failed job does not affect others. After `NO_ANSWER` the sensor may
    /// have accepted the request. Repeating an ID is safe; an unknown ID succeeds.
    ///
    /// System and Security Administrators may cancel. Scoped callers get
    /// `Forbidden` outside their customers or accessible hosts. Every caller
    /// gets `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER` with `sensor` outside the
    /// customer's applied profiles, and `CUSTOMER_DELETION_IN_PROGRESS` during
    /// an unfinished or stopped deletion, which also removes sensor jobs.
    /// `PACKET_EXTRACTION_INVALID` names `field` and `id` for duplicate UUIDs;
    /// a malformed UUID omits `id`. Wrong GraphQL types get ordinary errors.
    /// Refusals reject the whole operation before any request. A sensor's
    /// earlier customer cannot cancel even a job it started before the move.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))")]
    async fn cancel_packet_extractions(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        jobs: Vec<PacketExtractionJobInput>,
    ) -> Result<Vec<PacketExtractionReply>> {
        let uuids = ids(jobs.iter().map(|j| &j.id), "jobs")?;
        let sensors: Vec<_> = jobs.iter().map(|j| j.sensor.clone()).collect();
        let customer = access(ctx, &customer_id, &sensors)?;
        let manager = ctx.data::<SharedAgentManager>()?;
        let answers = join_all(jobs.iter().zip(uuids).map(async |(job, id)| {
            timeout(
                ANSWER_TIMEOUT,
                manager.cancel_packet_extraction(&job.sensor, id),
            )
            .await
            .unwrap_or(Err(PacketStorageFailure::NoAnswer))
        }))
        .await;
        check_access(ctx, customer, &sensors)?;
        Ok(jobs
            .into_iter()
            .zip(answers)
            .map(|(job, answer)| PacketExtractionReply::new(job.sensor, job.id, answer))
            .collect())
    }
}

#[derive(Default)]
pub(in crate::graphql) struct PacketExtractionQuery;

#[Object]
impl PacketExtractionQuery {
    /// Reads sensor jobs concurrently, with 10 seconds per job, without storing
    /// or retrying anything. Answers preserve input order, including several
    /// jobs on one sensor. An empty list returns an empty answer. One failure
    /// does not affect others. Every request can be repeated with the same ID;
    /// after `NO_ANSWER` the sensor may have accepted the request nevertheless.
    ///
    /// System Administrators, Security Administrators, Security Managers and
    /// Security Monitors may query. Scoped callers get `Forbidden` outside
    /// their customers or accessible hosts. Every caller gets
    /// `PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER` with `sensor` for a sensor outside
    /// the customer's applied profiles, of any role, and
    /// `CUSTOMER_DELETION_IN_PROGRESS` for an unfinished or stopped deletion.
    /// `PACKET_EXTRACTION_INVALID` names `field` and `id` for duplicate UUIDs;
    /// a malformed UUID omits `id`. Wrong GraphQL types get ordinary errors.
    /// Refusals reject the whole query before any request. A sensor's earlier
    /// customer cannot read even a job it started before the move.
    #[graphql(guard = "RoleGuard::new(Role::SystemAdministrator)
        .or(RoleGuard::new(Role::SecurityAdministrator))
        .or(RoleGuard::new(Role::SecurityManager))
        .or(RoleGuard::new(Role::SecurityMonitor))")]
    async fn packet_extraction_statuses(
        &self,
        ctx: &Context<'_>,
        customer_id: ID,
        jobs: Vec<PacketExtractionJobInput>,
    ) -> Result<Vec<SensorPacketExtraction>> {
        let uuids = ids(jobs.iter().map(|j| &j.id), "jobs")?;
        let sensors: Vec<_> = jobs.iter().map(|j| j.sensor.clone()).collect();
        let customer = access(ctx, &customer_id, &sensors)?;
        let manager = ctx.data::<SharedAgentManager>()?;
        let answers = join_all(jobs.iter().zip(uuids).map(async |(job, id)| {
            timeout(
                ANSWER_TIMEOUT,
                manager.packet_extraction_status(&job.sensor, id),
            )
            .await
            .unwrap_or(Err(PacketStorageFailure::NoAnswer))
        }))
        .await;
        check_access(ctx, customer, &sensors)?;
        Ok(jobs
            .into_iter()
            .zip(answers)
            .map(|(job, answer)| SensorPacketExtraction::new(job.sensor, job.id, answer))
            .collect())
    }
}

fn access(ctx: &Context<'_>, customer: &ID, sensors: &[String]) -> Result<u32> {
    check_customer_membership(ctx, customer)?;
    let customer = parse_customer_id(customer)?;
    check_access(ctx, customer, sensors)?;
    Ok(customer)
}

fn check_times(
    ctx: &Context<'_>,
    customer: u32,
    sensors: &[String],
    ids: &[ID],
    requests: &[protocol::PacketExtractionRequest],
) -> Result<()> {
    let store = get_store(ctx)?;
    for (i, ((sensor, id), request)) in sensors.iter().zip(ids).zip(requests).enumerate() {
        let times: Vec<_> = match &request.conditions {
            protocol::PacketConditions::Sessions(sessions) => sessions
                .iter()
                .enumerate()
                .map(|(j, s)| {
                    (
                        s.range,
                        s.margin,
                        format!("extractions.{i}.conditions.sessions.{j}"),
                    )
                })
                .collect(),
            protocol::PacketConditions::Range(r) => vec![(
                r.range,
                r.margin,
                format!("extractions.{i}.conditions.range"),
            )],
        };
        for (range, margin, field) in times {
            let range = widened(range, margin)
                .ok_or_else(|| async_graphql::Error::new("invalid widened extraction range"))?;
            let owned = sensor_parts(&store, customer, sensor, range.clone())?;
            if owned.parts.len() != 1 || owned.parts.first() != Some(&range) {
                let parts = owned
                    .parts
                    .iter()
                    .map(|p| {
                        object([
                            ("start", Value::from(from_nanos(p.start).to_string())),
                            ("end", Value::from(from_nanos(p.end).to_string())),
                        ])
                    })
                    .collect();
                return Err(async_graphql::Error::new(
                    "packet extraction time is not owned by the customer",
                )
                .extend_with(|_, e| {
                    e.set("code", TIME_NOT_OWNED);
                    e.set("id", id.as_str());
                    e.set("sensor", sensor.as_str());
                    e.set("field", field);
                    e.set("parts", Value::List(parts));
                }));
            }
        }
    }
    Ok(())
}
