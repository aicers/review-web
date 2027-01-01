//! Extraction forwarding, refusals, ownership and signed-URL secrecy.

use async_graphql::{Request, Variables};
use review_protocol::types as p;

use super::*;
use crate::graphql::RoleGuard;

mod inputs;
mod secrecy;
mod statuses;

const ID1: &str = "00000000-0000-0000-0000-000000000001";
const ID2: &str = "00000000-0000-0000-0000-000000000002";
const ID3: &str = "00000000-0000-0000-0000-000000000003";
const URL: &str = "https://store.example.com/part%2Fone?sig=secret%2bMARKER%3D";
const SELECTION: &str = "sensor id failure { reason message }";
const STATUS: &str = "sensor id failure { reason message } status {
    state waitingFor scannedBytes foundPackets foundBytes remainingParts partUrlsNeeded
    error { reason message }
    result { packets firstPacketTime lastPacketTime truncatedAt
        file { bytes sha256 parts { number bytes sha256 } }
        availability { start end stopped coverage channels { inputPort channelVlan coverage } }
        losses { notStored notReceived stoppedNanoseconds } }
}";

#[derive(Clone, Debug)]
enum ExtractionCall {
    Start(String, p::PacketExtractionRequest),
    Status(String, Uuid),
    Upload(String, p::PacketUploadRequest),
    Cancel(String, Uuid),
}

#[derive(Clone)]
enum Reply {
    Ok,
    Failure(fn() -> PacketStorageFailure),
    Status(p::PacketJobStatus),
    After(Arc<Semaphore>),
    Silent,
}

#[derive(Default)]
struct ExtractionManager {
    calls: Mutex<Vec<ExtractionCall>>,
    replies: Mutex<HashMap<String, Reply>>,
}

impl ExtractionManager {
    async fn answer(
        &self,
        sensor: &str,
        call: ExtractionCall,
    ) -> Result<p::PacketJobStatus, PacketStorageFailure> {
        self.calls.lock().unwrap().push(call);
        let reply = self
            .replies
            .lock()
            .unwrap()
            .get(sensor)
            .cloned()
            .unwrap_or(Reply::Ok);
        match reply {
            Reply::Ok => Ok(p::PacketJobStatus::Unknown),
            Reply::Failure(f) => Err(f()),
            Reply::Status(s) => Ok(s),
            Reply::After(gate) => {
                gate.acquire().await.unwrap().forget();
                Ok(p::PacketJobStatus::Unknown)
            }
            Reply::Silent => std::future::pending().await,
        }
    }

    fn calls(&self) -> Vec<ExtractionCall> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }
}

impl_test_agent_manager! { ExtractionManager {
    async fn start_packet_extraction(&self, sensor: &str, request: &p::PacketExtractionRequest) -> Result<(), PacketStorageFailure> {
        self.answer(sensor, ExtractionCall::Start(sensor.into(), request.clone())).await.map(|_| ())
    }
    async fn packet_extraction_status(&self, sensor: &str, id: Uuid) -> Result<p::PacketJobStatus, PacketStorageFailure> {
        self.answer(sensor, ExtractionCall::Status(sensor.into(), id)).await
    }
    async fn upload_packet_extraction(&self, sensor: &str, request: &p::PacketUploadRequest) -> Result<(), PacketStorageFailure> {
        self.answer(sensor, ExtractionCall::Upload(sensor.into(), request.clone())).await.map(|_| ())
    }
    async fn cancel_packet_extraction(&self, sensor: &str, id: Uuid) -> Result<(), PacketStorageFailure> {
        self.answer(sensor, ExtractionCall::Cancel(sensor.into(), id)).await.map(|_| ())
    }
} }

struct ExtractionFixture {
    schema: TestSchema,
    manager: Arc<ExtractionManager>,
    node_a: u32,
}

impl ExtractionFixture {
    async fn new() -> Self {
        Self::prepared(|_| ()).await
    }

    async fn prepared(prepare: impl FnOnce(&Path)) -> Self {
        let manager = Arc::new(ExtractionManager::default());
        let (schema, node_a) = schema_prepared(manager.clone(), prepare).await;
        Self {
            schema,
            manager,
            node_a,
        }
    }

    async fn run(&self, request: Request) -> Response {
        self.as_role(request, Role::SystemAdministrator, None).await
    }

    async fn as_role(&self, request: Request, role: Role, scope: Option<Vec<u32>>) -> Response {
        self.schema
            .schema
            .execute(self.schema.request_with_context(
                request,
                RoleGuard::Role(role),
                Some(crate::graphql::CustomerIds(scope)),
            ))
            .await
    }

    async fn refused(&self, request: Request, expected: Value) {
        let answer = self.run(request).await;
        assert_eq!(refusal(&answer), expected);
        assert!(self.manager.calls().is_empty());
    }
}

fn copy_request(request: &Request) -> Request {
    let mut copy = Request::new(request.query.clone()).variables(request.variables.clone());
    copy.operation_name.clone_from(&request.operation_name);
    copy
}

fn job(sensor: &str, id: &str) -> Value {
    json!({"sensor": sensor, "id": id})
}

fn range() -> Value {
    json!({"start": START, "end": END, "margin": "0", "hosts": [],
    "ports": [], "protocols": [], "channels": [], "matchOuter": false})
}

fn session() -> Value {
    json!({"srcAddr": "2001:db8::1", "srcPort": 0, "dstAddr": "192.0.2.2",
    "dstPort": 65535, "protocol": 255, "start": START, "end": END, "margin": "0", "channels": []})
}

fn extraction(sensor: &str, id: &str, conditions: Value) -> Value {
    let mut value = json!({"sensor": sensor, "id": id, "maxFileBytes": "18446744073709551615",
        "partBytes": "9007199254740993", "secondsLeft": 2_147_483_647});
    value["conditions"] = conditions;
    value
}

fn variables<const N: usize>(values: [(&str, Value); N]) -> Variables {
    Variables::from_json(Value::Object(
        values
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    ))
}

fn start(extractions: Value) -> Request {
    Request::new(format!("mutation($inputs: [PacketExtractionInput!]!) {{ startPacketExtractions(customerId: \"1\", extractions: $inputs) {{ {SELECTION} }} }}"))
        .variables(variables([("inputs", extractions)]))
}

fn statuses(jobs: Value) -> Request {
    Request::new(format!("query($inputs: [PacketExtractionJobInput!]!) {{ packetExtractionStatuses(customerId: \"1\", jobs: $inputs) {{ {STATUS} }} }}"))
        .variables(variables([("inputs", jobs)]))
}

fn cancel(jobs: Value) -> Request {
    Request::new(format!("mutation($inputs: [PacketExtractionJobInput!]!) {{ cancelPacketExtractions(customerId: \"1\", jobs: $inputs) {{ {SELECTION} }} }}"))
        .variables(variables([("inputs", jobs)]))
}

fn upload(job: Value, parts: Value) -> Request {
    Request::new(format!("mutation($job: PacketExtractionJobInput!, $parts: PacketPartUrlsInput!) {{ uploadPacketExtraction(customerId: \"1\", job: $job, storeName: \"store.example.com:443\", storeAddresses: [\"192.0.2.1:443\", \"[2001:db8::1]:443\"], parts: $parts) {{ {SELECTION} }} }}"))
        .variables(variables([("job", job), ("parts", parts)]))
}

fn parts() -> Value {
    json!([{"number": 1, "url": URL}])
}

fn requests(sensors: &[&str]) -> Vec<Request> {
    let jobs = sensors
        .iter()
        .zip([ID1, ID2, ID3])
        .map(|(s, id)| job(s, id))
        .collect::<Vec<_>>();
    let extractions = sensors
        .iter()
        .zip([ID1, ID2, ID3])
        .map(|(s, id)| extraction(s, id, json!({"range": range()})))
        .collect::<Vec<_>>();
    let mut requests = vec![
        start(json!(extractions)),
        statuses(json!(jobs)),
        cancel(json!(jobs)),
    ];
    requests.extend(sensors.iter().map(|s| upload(job(s, ID1), parts())));
    requests
}

#[tokio::test]
async fn lists_keep_every_job_in_input_order_and_defaults_are_unsupported() {
    let test = ExtractionFixture::new().await;
    for request in requests(&[B, A, B]) {
        let answer = data(test.run(request).await);
        let entries = answer.as_object().unwrap().values().next().unwrap();
        if let Some(entries) = entries.as_array() {
            assert_eq!(
                entries
                    .iter()
                    .map(|e| e["sensor"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                [B, A, B]
            );
            assert_eq!(
                entries
                    .iter()
                    .map(|e| e["id"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                [ID1, ID2, ID3]
            );
        }
        for call in test.manager.calls() {
            match call {
                ExtractionCall::Status(sensor, id) | ExtractionCall::Cancel(sensor, id) => {
                    assert!([A, B].contains(&sensor.as_str()));
                    assert!([1, 2, 3].contains(&id.as_u128()));
                }
                ExtractionCall::Start(..) | ExtractionCall::Upload(..) => (),
            }
        }
    }
    for request in requests(&[]) {
        let answer = data(test.run(request).await);
        assert_eq!(
            answer.as_object().unwrap().values().next().unwrap(),
            &json!([])
        );
        assert!(test.manager.calls().is_empty());
    }
    let (schema, _) = schema_with(Arc::new(MockAgentManager {})).await;
    for request in requests(&[B, A]) {
        let answer = data(
            schema
                .schema
                .execute(schema.request_with_context(
                    request,
                    RoleGuard::Role(Role::SystemAdministrator),
                    None,
                ))
                .await,
        );
        let entries = answer.as_object().unwrap().values().next().unwrap();
        let entries = entries
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![entries.clone()]);
        for e in entries {
            assert_eq!(e["failure"]["reason"], "UNSUPPORTED");
        }
    }
}

#[tokio::test]
async fn each_failure_is_isolated_for_every_operation() {
    let test = ExtractionFixture::new().await;
    for (failure, reason, message) in [
        (
            (|| PacketStorageFailure::NotConnected) as fn() -> PacketStorageFailure,
            "NOT_CONNECTED",
            Value::Null,
        ),
        (|| PacketStorageFailure::NoAnswer, "NO_ANSWER", Value::Null),
        (
            || PacketStorageFailure::Unsupported,
            "UNSUPPORTED",
            Value::Null,
        ),
        (
            || PacketStorageFailure::Other(anyhow::anyhow!("sensor refused")),
            "ERROR",
            json!("sensor refused"),
        ),
    ] {
        test.manager
            .replies
            .lock()
            .unwrap()
            .insert(B.into(), Reply::Failure(failure));
        for request in requests(&[A, B, A]) {
            let answer = data(test.run(request).await);
            let entries = answer.as_object().unwrap().values().next().unwrap();
            let entries = entries
                .as_array()
                .cloned()
                .unwrap_or_else(|| vec![entries.clone()]);
            for e in entries {
                if e["sensor"] == B {
                    assert_eq!(e["failure"], json!({"reason": reason, "message": message}));
                    if let Some(status) = e.get("status") {
                        assert!(status.is_null());
                    }
                } else {
                    assert!(e["failure"].is_null());
                }
            }
        }
    }
}

#[tokio::test]
async fn lists_preserve_input_order_when_a_later_job_answers_first() {
    let test = ExtractionFixture::new().await;
    let gate = Arc::new(Semaphore::new(0));
    test.manager
        .replies
        .lock()
        .unwrap()
        .insert(A.into(), Reply::After(gate.clone()));
    test.manager.replies.lock().unwrap().insert(
        B.into(),
        Reply::Failure(|| PacketStorageFailure::Other(anyhow::anyhow!("sensor refused"))),
    );
    for request in requests(&[A, B, A]).into_iter().take(3) {
        let response = test.run(request);
        tokio::pin!(response);
        assert!(futures::poll!(response.as_mut()).is_pending());
        // Both jobs of A must be pending while B has already answered.
        assert_eq!(test.manager.calls().len(), 3);
        gate.add_permits(2);
        let answer = data(response.await);
        let entries = answer
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .as_array()
            .unwrap();
        for ((entry, sensor), id) in entries.iter().zip([A, B, A]).zip([ID1, ID2, ID3]) {
            assert_eq!(entry["sensor"], sensor);
            assert_eq!(entry["id"], id);
            if sensor == B {
                assert_eq!(entry["failure"]["reason"], "ERROR");
            } else {
                assert!(entry["failure"].is_null());
            }
        }
        assert_eq!(entries.len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn concurrent_timeouts_are_ten_seconds_for_every_operation() {
    let test = ExtractionFixture::new().await;
    for s in [A, B, D] {
        test.manager
            .replies
            .lock()
            .unwrap()
            .insert(s.into(), Reply::Silent);
    }
    for request in requests(&[A, B, D]) {
        let then = Instant::now();
        let answer = data(test.run(request).await);
        assert_eq!(then.elapsed(), ANSWER_TIMEOUT);
        let entries = answer.as_object().unwrap().values().next().unwrap();
        let entries = entries
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![entries.clone()]);
        for e in entries {
            assert_eq!(e["failure"]["reason"], "NO_ANSWER");
        }
    }
}

#[tokio::test]
async fn whole_operation_access_deletion_and_role_guards() {
    let test = ExtractionFixture::new().await;
    for name in ["draft", "moving"] {
        put_node(
            &test.schema.store(),
            name,
            if name == "moving" { Some(2) } else { None },
            Some(1),
        );
    }
    for sensor in [
        C,
        "piglet.unknown.example.com",
        "piglet.draft.example.com",
        "piglet.moving.example.com",
    ] {
        let mut cases = requests(&[A, sensor, B]);
        cases.truncate(3);
        cases.push(upload(job(sensor, ID1), parts()));
        for request in cases {
            test.refused(
                request,
                json!({"code": "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER", "sensor": sensor}),
            )
            .await;
        }
    }
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for request in requests(&[A]) {
            let mutation = !request.query.starts_with("query");
            let answer = test
                .as_role(copy_request(&request), role, Some(vec![1]))
                .await;
            if mutation && matches!(role, Role::SecurityManager | Role::SecurityMonitor) {
                assert_message(&answer, "Forbidden");
            } else {
                data(answer);
            }
            test.manager.calls();
            let answer = test.as_role(request, role, Some(vec![2])).await;
            if role == Role::SystemAdministrator {
                data(answer);
                test.manager.calls();
            } else {
                assert_message(&answer, "Forbidden");
            }
            assert!(test.manager.calls().is_empty());
        }
    }
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for request in requests(&[C]) {
            let answer = test
                .as_role(copy_request(&request), role, Some(vec![1]))
                .await;
            if role == Role::SystemAdministrator {
                assert_eq!(
                    refusal(&answer)["code"],
                    "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER"
                );
            } else {
                assert_message(&answer, "Forbidden");
            }
            assert!(test.manager.calls().is_empty());
            let mut other_customer = request;
            other_customer.query = other_customer
                .query
                .replace("customerId: \"1\"", "customerId: \"2\"");
            let answer = test.as_role(other_customer, role, Some(vec![1])).await;
            if role == Role::SystemAdministrator {
                data(answer);
                test.manager.calls();
            } else {
                assert_message(&answer, "Forbidden");
            }
            assert!(test.manager.calls().is_empty());
        }
    }
    put_running_job(&test.schema.store(), 2, &["c.example.com"]);
    for request in requests(&[A]) {
        data(test.run(request).await);
    }
    test.manager.calls();
    for put_job in [put_running_job, put_stopped_job] {
        put_job(&test.schema.store(), 1, &["a.example.com"]);
        for request in requests(&[A]) {
            assert_locked(&test.run(request).await);
            assert!(test.manager.calls().is_empty());
        }
    }
}

#[tokio::test]
async fn access_changes_hide_statuses_but_preserve_mutation_replies() {
    for change in 0..3 {
        for request in requests(&[A, B]).into_iter().take(4) {
            let query = request.query.starts_with("query");
            let count = if request.query.contains("uploadPacketExtraction") {
                1
            } else {
                2
            };
            let test = ExtractionFixture::new().await;
            let gate = Arc::new(Semaphore::new(0));
            test.manager
                .replies
                .lock()
                .unwrap()
                .insert(A.into(), Reply::After(gate.clone()));
            let response = test.run(request);
            tokio::pin!(response);
            assert!(futures::poll!(response.as_mut()).is_pending());
            assert_eq!(test.manager.calls().len(), count);
            match change {
                0 => move_node(&test.schema.store(), test.node_a, 2),
                1 => put_running_job(&test.schema.store(), 1, &["a.example.com"]),
                _ => put_stopped_job(&test.schema.store(), 1, &["a.example.com"]),
            }
            gate.add_permits(1);
            let answer = response.await;
            if !query {
                let result = data(answer);
                let result = result.as_object().unwrap().values().next().unwrap();
                let replies = result
                    .as_array()
                    .map_or_else(|| vec![result], |rows| rows.iter().collect());
                assert_eq!(replies.len(), count);
                for reply in replies {
                    assert!(reply["failure"].is_null(), "{reply}");
                    assert!(reply["id"] == ID1 || reply["id"] == ID2);
                }
            } else if change == 0 {
                assert_eq!(
                    refusal(&answer),
                    json!({"code": "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER", "sensor": A})
                );
            } else {
                assert_locked(&answer);
            }
            assert!(test.manager.calls().is_empty());
        }
    }
}

#[tokio::test]
async fn ownership_checks_both_forms_margins_sessions_and_two_moves() {
    let test = ExtractionFixture::new().await;
    move_node(&test.schema.store(), test.node_a, 2);
    for request in requests(&[A]) {
        test.refused(
            request,
            json!({"code": "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER", "sensor": A}),
        )
        .await;
    }
    let boundary = test
        .schema
        .store()
        .sensor_customers_map()
        .parts(2, A, i64::MIN..i64::MAX)
        .unwrap()
        .parts[0]
        .start;
    for sessions in [false, true] {
        for (offset, margin, accepted) in [(0, 0, true), (-1, 0, false), (0, 1, false)] {
            let mut r = if sessions { session() } else { range() };
            r["start"] = json!(super::super::from_nanos(boundary + offset).to_string());
            r["end"] = json!(super::super::from_nanos(boundary + 100).to_string());
            r["margin"] = json!(margin.to_string());
            let conditions = if sessions {
                json!({"sessions": [session(), r]})
            } else {
                json!({"range": r})
            };
            // Both sessions must belong to the new customer.
            let conditions = if sessions {
                let mut c = conditions;
                c["sessions"][0] = c["sessions"][1].clone();
                c["sessions"][0]["start"] = json!(super::super::from_nanos(boundary).to_string());
                c["sessions"][0]["margin"] = json!("0");
                c
            } else {
                conditions
            };
            let mut request = start(json!([extraction(A, ID1, conditions)]));
            request.query = request
                .query
                .replace("customerId: \"1\"", "customerId: \"2\"");
            let answer = test.run(request).await;
            if accepted {
                data(answer);
                test.manager.calls();
            } else {
                let e = refusal(&answer);
                assert_eq!(e["code"], "PACKET_EXTRACTION_TIME_NOT_OWNED");
                assert_eq!(e["id"], ID1);
                assert_eq!(e["sensor"], A);
                assert_eq!(
                    e["field"],
                    if sessions {
                        "extractions.0.conditions.sessions.1"
                    } else {
                        "extractions.0.conditions.range"
                    }
                );
                assert_eq!(
                    e["parts"][0]["start"],
                    super::super::from_nanos(boundary).to_string()
                );
                assert!(test.manager.calls().is_empty());
            }
        }
    }
    move_node(&test.schema.store(), test.node_a, 1);
    let back = test
        .schema
        .store()
        .sensor_customers_map()
        .parts(1, A, i64::MIN..i64::MAX)
        .unwrap()
        .parts[1]
        .start;
    let mut r = range();
    r["start"] = json!(super::super::from_nanos(boundary - 1).to_string());
    r["end"] = json!(super::super::from_nanos(back + 1).to_string());
    let answer = test
        .run(start(json!([extraction(A, ID1, json!({"range": r}))])))
        .await;
    assert_eq!(refusal(&answer)["parts"].as_array().unwrap().len(), 2);
    assert!(test.manager.calls().is_empty());
    r["start"] = json!(super::super::from_nanos(back).to_string());
    data(
        test.run(start(json!([extraction(A, ID1, json!({"range": r}))])))
            .await,
    );
}

#[tokio::test]
async fn unregistered_time_is_refused_and_first_unowned_job_is_named() {
    let registered = START
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_nanosecond()
        .try_into()
        .unwrap();
    let test =
        ExtractionFixture::prepared(|dir| put_history(dir, A, &[(registered, Some(1))])).await;
    let mut r = range();
    r["start"] = json!(super::super::from_nanos(registered - 1).to_string());
    let bad = extraction(A, ID2, json!({"range": r}));
    let answer = test
        .run(start(json!([
            extraction(B, ID1, json!({"range": range()})),
            bad.clone(),
            extraction(A, ID3, bad["conditions"].clone())
        ])))
        .await;
    assert_eq!(
        refusal(&answer),
        json!({"code": "PACKET_EXTRACTION_TIME_NOT_OWNED", "id": ID2,
        "sensor": A, "field": "extractions.1.conditions.range", "parts": [{"start": START, "end": END}]})
    );
    assert!(test.manager.calls().is_empty());
    data(
        test.run(start(json!([extraction(
            A,
            ID1,
            json!({"range": range()})
        )])))
        .await,
    );
}

#[tokio::test]
async fn a_marked_sensor_is_refused_for_packet_extractions_without_contacting_it() {
    let test = ExtractionFixture::new().await;
    crate::graphql::run_test_support::mark_restored_sensor(&test.schema.store(), A, None);
    for request in [
        start(json!([extraction(A, ID1, json!({"range": range()}))])),
        statuses(json!([job(A, ID1)])),
    ] {
        test.refused(
            request,
            json!({"code":"PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER", "sensor":A}),
        )
        .await;
    }
    let response = test
        .run(start(json!([extraction(
            B,
            ID1,
            json!({"range": range()})
        )])))
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(test.manager.calls().len(), 1);
}

#[tokio::test]
async fn restored_sensor_extractions_check_current_membership_and_the_move_boundary() {
    for explicit in [false, true] {
        let test = ExtractionFixture::new().await;
        let now = review_database::timestamp::to_i64_nanos(jiff::Timestamp::now()).unwrap();
        let moved = crate::graphql::run_test_support::mark_restored_sensor(
            &test.schema.store(),
            A,
            explicit.then_some(now),
        );
        for stage in 0..4 {
            if stage > 0 {
                let store = test.schema.store();
                let (node, _, _) = store.node_map().get_by_id(test.node_a).unwrap().unwrap();
                let old = NodeUpdate::from(node.clone());
                let mut new = NodeUpdate::from(node);
                match stage {
                    1 => new.profile.as_mut().unwrap().description = "changed".into(),
                    2 => new.name = Some("renamed".into()),
                    3 => new.profile.as_mut().unwrap().customer_id = 2,
                    _ => unreachable!(),
                }
                store.node_map().update(test.node_a, &old, &new).unwrap();
            }
            for customer in [1, 2, 3] {
                for sessions in [false, true] {
                    let mut r = if sessions { session() } else { range() };
                    r["start"] = json!(super::super::from_nanos(moved - 1).to_string());
                    r["end"] = json!(super::super::from_nanos(moved + 1).to_string());
                    let conditions = if sessions {
                        json!({"sessions":[r]})
                    } else {
                        json!({"range":r})
                    };
                    let mut request = start(json!([extraction(A, ID1, conditions)]));
                    request.query = request
                        .query
                        .replace("customerId: \"1\"", &format!("customerId: \"{customer}\""));
                    let response = test
                        .as_role(request, Role::SecurityAdministrator, Some(vec![customer]))
                        .await;
                    if (stage < 3 && customer == 1) || (stage == 3 && customer == 2) {
                        assert_eq!(
                            refusal(&response)["code"],
                            if stage == 3 {
                                "PACKET_EXTRACTION_TIME_NOT_OWNED"
                            } else {
                                "PACKET_STORAGE_SENSOR_NOT_IN_CUSTOMER"
                            }
                        );
                    } else {
                        assert_message(&response, "Forbidden");
                    }
                    assert!(test.manager.calls().is_empty());
                }
            }
        }
        let since = test
            .schema
            .store()
            .sensor_customers_map()
            .parts(2, A, 0..i64::MAX)
            .unwrap()
            .parts[0]
            .start;
        for sessions in [false, true] {
            let mut r = if sessions { session() } else { range() };
            r["start"] = json!(super::super::from_nanos(since).to_string());
            r["end"] = json!(super::super::from_nanos(since + 100).to_string());
            let conditions = if sessions {
                json!({"sessions":[r]})
            } else {
                json!({"range":r})
            };
            let mut request = start(json!([extraction(A, ID1, conditions)]));
            request.query = request
                .query
                .replace("customerId: \"1\"", "customerId: \"2\"");
            let response = test
                .as_role(request, Role::SecurityAdministrator, Some(vec![2]))
                .await;
            assert!(response.errors.is_empty(), "{:?}", response.errors);
            assert_eq!(test.manager.calls().len(), 1);
        }
    }
}
