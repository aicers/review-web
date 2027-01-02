use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_graphql::Response;
use review_database::{
    Agent, AgentKind, AgentStatus, Lifecycle, Node, NodeProfile, NodeUpdate, Store,
};
use review_protocol::types::PacketStorageStatus;
use serde_json::{Value, json};
use tokio::{sync::Semaphore, time::Instant};
use uuid::Uuid;

use self::storage_status::StatusAnswer;
use super::ANSWER_TIMEOUT;
use crate::backend::{
    AcceptedPacketHold, PacketHoldFailure, PacketStorageFailure, PacketTimeRange,
};
use crate::graphql::{
    MockAgentManager, Role, SharedAgentManager, TestSchema,
    customer_deletion_guard::test_support::{
        assert_locked, put_completed_job, put_running_job, put_stopped_job,
    },
    store_failure::test_support::assert_fixed_answer,
};

mod closed_times;
mod extraction;
mod storage_status;

/// The sensors of customer 1.
const A: &str = "piglet.a.example.com";
const B: &str = "piglet.b.example.com";
const D: &str = "piglet.d.example.com";
/// The sensor of customer 2.
const C: &str = "piglet.c.example.com";
const START: &str = "2026-01-02T03:04:05.000000001Z";
const END: &str = "2026-01-02T04:00:00.123456789Z";

/// How a sensor answers when it is asked to hold a range.
#[derive(Clone)]
enum Answer {
    /// Accepts, with these remaining parts.
    Accept(Vec<PacketTimeRange>),
    Fail(fn() -> PacketHoldFailure),
    /// Never answers.
    Silent,
    /// Accepts once it gets a permit.
    AcceptAfter(Arc<Semaphore>),
    /// Fails once it gets a permit.
    FailAfter(Arc<Semaphore>),
}

/// What the manager was asked.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Call {
    Hold(String, Uuid, PacketTimeRange),
    Release(String, Uuid),
    Status(String),
    /// The sensors, and how many holds each customer had then.
    Changed(Vec<String>, [usize; 2]),
}

type Hook = Box<dyn Fn(&Store, Uuid) + Send + Sync>;

/// A manager whose sensors accept every hold unless told otherwise.
#[derive(Default)]
struct Manager {
    store: OnceLock<Arc<RwLock<Store>>>,
    answers: Mutex<HashMap<String, Answer>>,
    /// Runs as a sensor is asked to hold a range.
    on_hold: Mutex<Option<Hook>>,
    /// The sensors that do not confirm a release, and those that never answer
    /// one.
    failing_releases: Mutex<HashSet<String>>,
    silent_releases: Mutex<HashSet<String>>,
    fails_to_send: AtomicBool,
    /// Whether it never returns when it is told of a change.
    hangs_on_change: AtomicBool,
    /// How the sensors answer when they are asked for their status.
    statuses: Mutex<HashMap<String, StatusAnswer>>,
    /// Runs as a sensor is asked for its status.
    on_status: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    calls: Mutex<Vec<Call>>,
}

impl Manager {
    fn answer(&self, sensor: &str, answer: Answer) {
        self.answers
            .lock()
            .unwrap()
            .insert(sensor.to_string(), answer);
    }

    /// Returns the calls since the last time it was asked.
    fn calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }

    /// Returns the sensors asked to hold and those asked to release since the
    /// last time it was asked, each sorted, and asserts that it was not told
    /// of a change.
    fn asked(&self) -> (Vec<String>, Vec<String>) {
        let (mut held, mut released) = (Vec::new(), Vec::new());
        let mut ids = HashSet::new();
        for call in self.calls() {
            match call {
                Call::Hold(sensor, id, _) => {
                    held.push(sensor);
                    ids.insert(id);
                }
                Call::Release(sensor, id) => {
                    released.push(sensor);
                    ids.insert(id);
                }
                Call::Status(_) | Call::Changed(..) => panic!("{call:?}"),
            }
        }
        assert!(ids.len() <= 1, "{ids:?}");
        held.sort_unstable();
        released.sort_unstable();
        (held, released)
    }

    fn record(&self, call: Call) {
        self.calls.lock().unwrap().push(call);
    }
}

fn accepted(remaining: Vec<PacketTimeRange>) -> AcceptedPacketHold {
    AcceptedPacketHold {
        held_bytes: u64::MAX,
        remaining,
    }
}

impl_test_agent_manager! { Manager {
    async fn hold_packets(
        &self,
        sensor: &str,
        id: Uuid,
        range: &PacketTimeRange,
    ) -> Result<AcceptedPacketHold, PacketHoldFailure> {
        self.record(Call::Hold(sensor.to_string(), id, range.clone()));
        if let Some(hook) = self.on_hold.lock().unwrap().take() {
            hook(&self.store.get().unwrap().read().unwrap(), id);
        }
        let answer = self.answers.lock().unwrap().get(sensor).cloned();
        match answer {
            None => Ok(accepted(vec![range.clone()])),
            Some(Answer::Accept(remaining)) => Ok(accepted(remaining)),
            Some(Answer::Fail(failure)) => Err(failure()),
            Some(Answer::Silent) => std::future::pending().await,
            Some(Answer::AcceptAfter(gate)) => {
                gate.acquire().await.unwrap().forget();
                Ok(accepted(Vec::new()))
            }
            Some(Answer::FailAfter(gate)) => {
                gate.acquire().await.unwrap().forget();
                Err(PacketHoldFailure::NotConnected)
            }
        }
    }

    async fn release_packets(&self, sensor: &str, id: Uuid) -> Result<(), anyhow::Error> {
        self.record(Call::Release(sensor.to_string(), id));
        if self.silent_releases.lock().unwrap().contains(sensor) {
            std::future::pending::<()>().await;
        }
        if self.failing_releases.lock().unwrap().contains(sensor) {
            anyhow::bail!("not connected");
        }
        Ok(())
    }

    async fn packet_holds_changed(&self, sensors: &[String]) -> Result<(), anyhow::Error> {
        let stored = {
            let store = self.store.get().unwrap().read().unwrap();
            [1, 2].map(|customer| store.packet_holds_map().list(customer).unwrap().len())
        };
        self.record(Call::Changed(sensors.to_vec(), stored));
        if self.hangs_on_change.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fails_to_send.load(Ordering::SeqCst) {
            anyhow::bail!("cannot start sending");
        }
        Ok(())
    }

    async fn packet_storage_status(
        &self,
        sensor: &str,
    ) -> Result<PacketStorageStatus, PacketStorageFailure> {
        self.record(Call::Status(sensor.to_string()));
        if let Some(hook) = self.on_status.lock().unwrap().take() {
            hook();
        }
        let answer = self.statuses.lock().unwrap().get(sensor).cloned();
        match answer.expect("a sensor that is asked has an answer") {
            StatusAnswer::Status(status) => Ok(status),
            StatusAnswer::Fail(failure) => Err(failure()),
            StatusAnswer::Silent => std::future::pending().await,
        }
    }
} }

/// A schema whose customer 1 has the sensors [`A`], [`B`] and [`D`], and
/// customer 2 the sensor [`C`], all of them since before the history of their
/// customers began.
struct Fixture {
    schema: TestSchema,
    manager: Arc<Manager>,
    /// The ID of the node of [`A`].
    node_a: u32,
}

impl Fixture {
    async fn new() -> Self {
        Self::prepared(|_| ()).await
    }

    /// Returns a fixture on whose data directory `prepare` ran before the
    /// store was opened.
    async fn prepared(prepare: impl FnOnce(&Path)) -> Self {
        let manager = Arc::new(Manager::default());
        let (schema, node_a) = schema_prepared(manager.clone(), prepare).await;
        manager.store.set(Arc::clone(&schema.store)).ok().unwrap();
        Self {
            schema,
            manager,
            node_a,
        }
    }

    async fn admin(&self, query: &str) -> Response {
        self.schema.execute_as_system_admin(query).await
    }

    /// Adds a hold of `sensors` to customer 1, and returns its ID.
    async fn insert(&self, sensors: &[&str]) -> String {
        inserted(&data(self.admin(&insert(1, sensors, START, END)).await))
    }

    /// Returns the holds of `customer_id` as the query answers them.
    async fn holds(&self, customer_id: u32) -> Value {
        data(self.admin(&list(customer_id)).await)["packetHolds"].take()
    }

    /// Asserts that `mutation` is refused with exactly `extensions`, leaves
    /// the holds of both customers as they were, and sends nothing.
    async fn assert_refused(&self, mutation: &str, extensions: Value) {
        let before = (self.holds(1).await, self.holds(2).await);
        self.manager.calls();
        let res = self.admin(mutation).await;
        assert_eq!(refusal(&res), extensions, "{mutation}");
        assert_eq!(self.manager.calls(), [], "{mutation}");
        assert_eq!(
            (self.holds(1).await, self.holds(2).await),
            before,
            "{mutation}"
        );
    }

    /// Moves the node of [`A`] to `customer_id`, and returns the time of the
    /// move.
    fn move_a(&self, customer_id: u32) -> jiff::Timestamp {
        move_node(&self.schema.store(), self.node_a, customer_id);
        self.latest_part_of_a(customer_id)
    }

    /// Returns when the latest time of [`A`] that belongs to `customer_id`
    /// began.
    fn latest_part_of_a(&self, customer_id: u32) -> jiff::Timestamp {
        let owned = self
            .schema
            .store()
            .sensor_customers_map()
            .parts(customer_id, A, 0..i64::MAX)
            .unwrap();
        super::from_nanos(owned.parts.last().unwrap().start)
    }

    /// Runs `query` as a system administrator in a task.
    fn spawn(self: &Arc<Self>, query: String) -> tokio::task::JoinHandle<Response> {
        let test = Arc::clone(self);
        tokio::spawn(async move { test.admin(&query).await })
    }

    /// Waits until `sensors` were asked to hold a range.
    async fn asked_to_hold(&self, sensors: &[&str]) {
        loop {
            let asked: HashSet<String> = self
                .manager
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter_map(|call| match call {
                    Call::Hold(sensor, ..) => Some(sensor.clone()),
                    _ => None,
                })
                .collect();
            if sensors.iter().all(|sensor| asked.contains(*sensor)) {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    /// Waits until `users` operations hold or wait for the lock of
    /// `customer_id`.
    async fn operations(&self, customer_id: u32, users: usize) {
        while self.schema.packet_hold_operations.users(customer_id) != users {
            tokio::task::yield_now().await;
        }
    }
}

/// Returns a schema with `manager` and the nodes of [`Fixture`], and the ID of
/// the node of [`A`].
async fn schema_with(manager: SharedAgentManager) -> (TestSchema, u32) {
    schema_prepared(manager, |_| ()).await
}

/// Does what [`schema_with`] does, and runs `prepare` on the data directory
/// before the schema's store is opened.
async fn schema_prepared(
    manager: SharedAgentManager,
    prepare: impl FnOnce(&Path),
) -> (TestSchema, u32) {
    let dir = tempfile::tempdir().unwrap();
    let backup = tempfile::tempdir().unwrap();
    let node_a = {
        let store = Store::new(dir.path(), backup.path(), None).unwrap();
        let node_a = put_node(&store, "a", Some(1), None);
        put_node(&store, "b", Some(1), None);
        put_node(&store, "d", Some(1), None);
        put_node(&store, "c", Some(2), None);
        node_a
    };
    forget_history(dir.path());
    prepare(dir.path());
    (TestSchema::new_in(manager, dir).await, node_a)
}

/// Removes the history of the sensors' customers, as if every node had been
/// stored before the table existed.
fn forget_history(data_dir: &Path) {
    let db = open_tables(data_dir);
    let history = db.cf_handle("sensor_customers").unwrap();
    let names: Vec<_> = db
        .iterator_cf(history, rocksdb::IteratorMode::Start)
        .map(|row| row.unwrap().0)
        .collect();
    assert_eq!(names.len(), 4);
    for name in names {
        db.delete_cf(history, name).unwrap();
    }
}

/// Gives customer 1 the hold `id` with a value that cannot be decoded.
fn put_unreadable_hold(data_dir: &Path, id: Uuid) {
    let db = open_tables(data_dir);
    let holds = db.cf_handle("packet_holds").unwrap();
    let key = [&1_u32.to_be_bytes()[..], id.as_bytes()].concat();
    db.put_cf(holds, key, [0xff]).unwrap();
}

/// Gives `sensor` the history `entries`: from each time on, in nanoseconds
/// since 1970, it belonged to the customer, or to nobody who may be named.
fn put_history(data_dir: &Path, sensor: &str, entries: &[(i64, Option<u32>)]) {
    use bincode::Options;

    let db = open_tables(data_dir);
    let history = db.cf_handle("sensor_customers").unwrap();
    let row = bincode::DefaultOptions::new().serialize(entries).unwrap();
    db.put_cf(history, sensor, row).unwrap();
}

/// Opens the tables of a store that is closed.
fn open_tables(data_dir: &Path) -> rocksdb::OptimisticTransactionDB<rocksdb::SingleThreaded> {
    let path = data_dir.join("states.db");
    let options = rocksdb::Options::default();
    // Every column family of an existing database has to be opened with it.
    let families = rocksdb::DB::list_cf(&options, &path).unwrap();
    rocksdb::OptimisticTransactionDB::open_cf(&options, &path, families).unwrap()
}

/// Stores the node `<name>.example.com` with a Sensor, its applied and draft
/// profile of the given customers, and returns its ID.
fn put_node(store: &Store, name: &str, applied: Option<u32>, draft: Option<u32>) -> u32 {
    let profile = |customer_id| NodeProfile {
        customer_id,
        description: String::new(),
        hostname: format!("{name}.example.com"),
    };
    let node = Node {
        host_address: None,
        id: u32::MAX,
        name: name.to_string(),
        name_draft: Some(name.to_string()),
        profile: applied.map(profile),
        profile_draft: draft.map(profile),
        agents: vec![Agent {
            node_id: u32::MAX,
            key: "001.piglet".to_string(),
            kind: AgentKind::Sensor,
            status: AgentStatus::Enabled,
            config: None,
            draft: None,
            installed_version: None,
            installed_commit: None,
            lifecycle: Lifecycle::NotInstalled,
            bound_addrs: vec![],
            instance: None,
            run_as_root: false,
            run_as_root_draft: None,
            privilege_profile: None,
        }],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    store.node_map().put(&node).unwrap()
}

/// Gives the applied profile of the node `id` to `customer_id`.
fn move_node(store: &Store, id: u32, customer_id: u32) {
    let mut nodes = store.node_map();
    let (node, _, _) = nodes.get_by_id(id).unwrap().unwrap();
    let old = NodeUpdate::from(node.clone());
    let mut new = NodeUpdate::from(node);
    new.profile.as_mut().unwrap().customer_id = customer_id;
    nodes.update(id, &old, &new).unwrap();
}

fn time(text: &str) -> jiff::Timestamp {
    text.parse().unwrap()
}

fn range(start: &str, end: &str) -> PacketTimeRange {
    PacketTimeRange {
        start: time(start),
        end: time(end),
    }
}

fn nanosecond() -> jiff::SignedDuration {
    jiff::SignedDuration::from_nanos(1)
}

fn list(customer_id: u32) -> String {
    format!(
        r#"{{ packetHolds(customerId: "{customer_id}") {{
            id sensors start end memo markedBy markedAt
        }} }}"#
    )
}

fn insert(customer_id: u32, sensors: &[&str], start: &str, end: &str) -> String {
    format!(
        r#"mutation {{ insertPacketHold(
            customerId: "{customer_id}",
            hold: {{ sensors: {}, start: "{start}", end: "{end}", memo: " case 7 " }},
            account: " alice "
        ) {{
            hold {{ id sensors start end memo markedBy markedAt }}
            sensors {{ sensor heldBytes remaining {{ start end }} }}
        }} }}"#,
        json!(sensors)
    )
}

fn remove(customer_id: u32, id: &str) -> String {
    format!(r#"mutation {{ removePacketHold(customerId: "{customer_id}", id: "{id}") }}"#)
}

fn data(res: Response) -> Value {
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().unwrap()
}

/// Returns the ID of the hold in the answer of [`insert`].
fn inserted(answer: &Value) -> String {
    answer["insertPacketHold"]["hold"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Returns the extensions of the one error of `res`.
fn refusal(res: &Response) -> Value {
    let [error] = res.errors.as_slice() else {
        panic!("one error expected: {res:?}");
    };
    serde_json::to_value(&error.extensions).unwrap()
}

/// Asserts that `res` is the one error `message`, which has no code.
fn assert_message(res: &Response, message: &str) {
    let [error] = res.errors.as_slice() else {
        panic!("one error expected: {res:?}");
    };
    assert_eq!(error.message, message);
    assert!(error.extensions.is_none(), "{error:?}");
}

fn code(code: &str) -> Value {
    json!({ "code": code })
}

fn not_in_customer(sensor: &str) -> Value {
    json!({ "code": "PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER", "sensor": sensor })
}

fn not_owned(sensor: &str, parts: &[(&str, &str)]) -> Value {
    let parts: Vec<_> = parts
        .iter()
        .map(|(start, end)| json!({ "start": start, "end": end }))
        .collect();
    json!({ "code": "PACKET_HOLD_RANGE_NOT_OWNED", "sensor": sensor, "parts": parts })
}

#[tokio::test]
async fn a_hold_every_sensor_accepts_is_stored_and_returned_to_the_nanosecond() {
    let test = Fixture::new().await;
    assert_eq!(test.holds(1).await, json!([]));
    // The packets of the start and of a part in between are gone.
    test.manager.answer(
        A,
        Answer::Accept(vec![
            range(
                "2026-01-02T03:10:00.000000002Z",
                "2026-01-02T03:20:00.000000003Z",
            ),
            range("2026-01-02T03:30:00Z", END),
        ]),
    );
    let before = jiff::Timestamp::now();
    let mut answer = data(test.admin(&insert(1, &[B, A], START, END)).await);
    let after = jiff::Timestamp::now();

    let id = inserted(&answer);
    let marked_at = answer["insertPacketHold"]["hold"]["markedAt"].take();
    assert!((before..=after).contains(&time(marked_at.as_str().unwrap())));
    let mut hold = json!({
        "id": id,
        "sensors": [B, A],
        "start": START,
        "end": END,
        "memo": " case 7 ",
        "markedBy": "alice",
        "markedAt": null,
    });
    assert_eq!(
        answer["insertPacketHold"],
        json!({
            "hold": hold,
            "sensors": [
                {
                    "sensor": B,
                    "heldBytes": u64::MAX.to_string(),
                    "remaining": [{ "start": START, "end": END }],
                },
                {
                    "sensor": A,
                    "heldBytes": u64::MAX.to_string(),
                    "remaining": [
                        {
                            "start": "2026-01-02T03:10:00.000000002Z",
                            "end": "2026-01-02T03:20:00.000000003Z",
                        },
                        { "start": "2026-01-02T03:30:00Z", "end": END },
                    ],
                },
            ],
        })
    );
    hold["markedAt"] = marked_at;
    assert_eq!(test.holds(1).await, json!([hold]));
    assert_eq!(test.holds(2).await, json!([]));

    // The manager is told of the change once the hold is stored.
    let id = Uuid::parse_str(&id).unwrap();
    assert_eq!(
        test.manager.calls(),
        [
            Call::Hold(B.to_string(), id, range(START, END)),
            Call::Hold(A.to_string(), id, range(START, END)),
            Call::Changed(vec![B.to_string(), A.to_string()], [1, 0]),
        ]
    );

    // The latest mark is first. A range may be held again.
    let second = test.insert(&[A]).await;
    let third = test.insert(&[D]).await;
    let ids: Vec<_> = test
        .holds(1)
        .await
        .as_array()
        .unwrap()
        .iter()
        .map(|hold| hold["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, [third, second, id.to_string()]);
}

#[tokio::test]
async fn a_sensor_that_fails_is_named_with_its_reason_and_the_others_release_the_hold() {
    let test = Fixture::new().await;
    let cases: [(Answer, Value, &[&str]); 6] = [
        (
            Answer::Fail(|| PacketHoldFailure::LimitExceeded {
                held_bytes: 1,
                required_bytes: u64::MAX,
                limit_bytes: 3,
                unlisted_bytes: 0,
            }),
            json!({
                "reason": "LIMIT_EXCEEDED",
                "heldBytes": "1",
                "requiredBytes": "18446744073709551615",
                "limitBytes": "3",
                "unlistedBytes": "0",
            }),
            &[A, D],
        ),
        (
            Answer::Fail(|| PacketHoldFailure::NotConnected),
            json!({ "reason": "NOT_CONNECTED" }),
            &[A, D],
        ),
        (
            Answer::Fail(|| PacketHoldFailure::Unsupported),
            json!({ "reason": "UNSUPPORTED" }),
            &[A, D],
        ),
        // The sensor may have taken the hold in these.
        (
            Answer::Fail(|| PacketHoldFailure::NoAnswer),
            json!({ "reason": "NO_ANSWER" }),
            &[A, B, D],
        ),
        (
            Answer::Fail(|| {
                anyhow::anyhow!("reset")
                    .context("reading the answer")
                    .into()
            }),
            json!({ "reason": "ERROR", "message": "reading the answer: reset" }),
            &[A, B, D],
        ),
        (
            Answer::Fail(|| anyhow::anyhow!("no space").into()),
            json!({ "reason": "ERROR", "message": "no space" }),
            &[A, B, D],
        ),
    ];
    for (answer, mut failure, released) in cases {
        test.manager.answer(B, answer);
        let res = test.admin(&insert(1, &[A, B, D], START, END)).await;
        failure["sensor"] = json!(B);
        assert_eq!(
            refusal(&res),
            json!({ "code": "PACKET_HOLD_FAILED", "sensors": [failure] })
        );
        let (held, asked) = test.manager.asked();
        assert_eq!(held, [A, B, D]);
        assert_eq!(asked, released, "{failure}");
        assert_eq!(test.holds(1).await, json!([]));
    }

    // Every sensor that failed is named, in the order given.
    test.manager
        .answer(A, Answer::Fail(|| PacketHoldFailure::NotConnected));
    test.manager
        .answer(B, Answer::Fail(|| PacketHoldFailure::Unsupported));
    let res = test.admin(&insert(1, &[B, D, A], START, END)).await;
    assert_eq!(
        refusal(&res),
        json!({
            "code": "PACKET_HOLD_FAILED",
            "sensors": [
                { "sensor": B, "reason": "UNSUPPORTED" },
                { "sensor": A, "reason": "NOT_CONNECTED" },
            ],
        })
    );
    assert_eq!(test.manager.asked().1, [D]);
}

#[tokio::test(start_paused = true)]
async fn sensors_that_never_answer_take_no_longer_than_one() {
    let test = Fixture::new().await;
    for silent in [&[B][..], &[A, B, D]] {
        for sensor in silent {
            test.manager.answer(sensor, Answer::Silent);
        }
        let started = Instant::now();
        let res = test.admin(&insert(1, &[A, B, D], START, END)).await;
        assert!(
            (ANSWER_TIMEOUT..ANSWER_TIMEOUT + Duration::from_secs(1)).contains(&started.elapsed()),
            "{:?}",
            started.elapsed()
        );
        let failures: Vec<_> = silent
            .iter()
            .map(|sensor| json!({ "sensor": sensor, "reason": "NO_ANSWER" }))
            .collect();
        assert_eq!(
            refusal(&res),
            json!({ "code": "PACKET_HOLD_FAILED", "sensors": failures })
        );
        // Those that did not answer may have taken the hold.
        assert_eq!(test.manager.asked().1, [A, B, D]);
        assert_eq!(test.holds(1).await, json!([]));
    }
}

#[tokio::test(start_paused = true)]
async fn a_release_that_fails_changes_nothing_in_the_answer() {
    let test = Fixture::new().await;
    test.manager
        .answer(B, Answer::Fail(|| PacketHoldFailure::NotConnected));
    test.manager
        .failing_releases
        .lock()
        .unwrap()
        .insert(A.to_string());
    test.manager
        .silent_releases
        .lock()
        .unwrap()
        .insert(D.to_string());
    let res = test.admin(&insert(1, &[A, B, D], START, END)).await;
    assert_eq!(
        refusal(&res),
        json!({
            "code": "PACKET_HOLD_FAILED",
            "sensors": [{ "sensor": B, "reason": "NOT_CONNECTED" }],
        })
    );
    assert_eq!(test.manager.asked().1, [A, D]);
}

/// An implementation of `AgentManager` written before it had the methods for
/// holds has only their default.
#[tokio::test]
async fn a_manager_without_support_fails_for_each_sensor_and_every_removal_succeeds() {
    let (schema, _) = schema_with(Arc::new(MockAgentManager {})).await;
    let res = schema
        .execute_as_system_admin(&insert(1, &[B, A], START, END))
        .await;
    assert_eq!(
        refusal(&res),
        json!({
            "code": "PACKET_HOLD_FAILED",
            "sensors": [
                { "sensor": B, "reason": "UNSUPPORTED" },
                { "sensor": A, "reason": "UNSUPPORTED" },
            ],
        })
    );
    let id = Uuid::from_u128(7);
    schema
        .store()
        .packet_holds_map()
        .add(1, &stored_hold(id, A))
        .unwrap();
    let removed = data(
        schema
            .execute_as_system_admin(&remove(1, &id.to_string()))
            .await,
    );
    assert_eq!(removed, json!({ "removePacketHold": id.to_string() }));
}

/// Returns a hold as the table stores it.
fn stored_hold(id: Uuid, sensor: &str) -> review_database::PacketHold {
    review_database::PacketHold {
        id,
        sensors: vec![sensor.to_string()],
        start: time(START),
        end: time(END),
        memo: String::new(),
        marked_by: "bob".to_string(),
        marked_at: time(END),
    }
}

#[tokio::test]
async fn an_input_that_is_refused_changes_and_sends_nothing() {
    let test = Fixture::new().await;
    test.insert(&[A]).await;
    // A node whose draft alone belongs to the customer, or whose applied
    // profile belongs to another one.
    put_node(&test.schema.store(), "draft", None, Some(1));
    put_node(&test.schema.store(), "moving", Some(2), Some(1));

    let invalid = || code("PACKET_HOLD_RANGE_INVALID");
    let later = (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).to_string();
    for (sensors, start, end, extensions) in [
        (&[][..], START, END, code("PACKET_HOLD_SENSORS_EMPTY")),
        (
            &[A, B, B, A],
            START,
            END,
            json!({ "code": "PACKET_HOLD_SENSOR_DUPLICATED", "sensor": B }),
        ),
        (&[A], END, START, invalid()),
        (&[A], START, START, invalid()),
        (&[A], START, &later, invalid()),
        (&[A], "1969-12-31T23:59:59.999999999Z", END, invalid()),
        (&[A], "-009999-01-02T01:59:59Z", END, invalid()),
        (&[A, C], START, END, not_in_customer(C)),
        (&[""], START, END, not_in_customer("")),
        (
            &["a.example.com"],
            START,
            END,
            not_in_customer("a.example.com"),
        ),
        (
            &["piglet.none.example.com"],
            START,
            END,
            not_in_customer("piglet.none.example.com"),
        ),
        (
            &["piglet.draft.example.com"],
            START,
            END,
            not_in_customer("piglet.draft.example.com"),
        ),
        (
            &["piglet.moving.example.com"],
            START,
            END,
            not_in_customer("piglet.moving.example.com"),
        ),
    ] {
        test.assert_refused(&insert(1, sensors, start, end), extensions)
            .await;
    }

    let blank = insert(1, &[A], START, END).replace(" alice ", "  ");
    assert_message(
        &test.admin(&blank).await,
        "the account that makes the hold must not be empty",
    );
    for query in [
        list(1).replace("\"1\"", "\"x\""),
        insert(1, &[A], START, END).replace("\"1\"", "\"x\""),
        remove(1, "7").replace("\"1\"", "\"-1\""),
    ] {
        assert_message(&test.admin(&query).await, "invalid customer ID");
    }
    assert_eq!(test.manager.calls(), []);
    assert_eq!(test.holds(1).await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_range_may_start_at_1970_and_end_now_but_not_later() {
    let test = Fixture::new().await;
    let now = jiff::Timestamp::now();
    for (end, accepted) in [
        (now, true),
        (now + jiff::SignedDuration::from_mins(5), false),
    ] {
        let mutation = insert(1, &[A], "1970-01-01T00:00:00Z", &end.to_string());
        if accepted {
            data(test.admin(&mutation).await);
        } else {
            test.assert_refused(&mutation, code("PACKET_HOLD_RANGE_INVALID"))
                .await;
        }
    }
}

#[tokio::test]
async fn only_time_of_the_customer_can_be_held_on_a_sensor_that_moved() {
    let test = Fixture::new().await;
    let moved = test.move_a(2);
    let before = (moved - nanosecond()).to_string();
    let moved = moved.to_string();
    let end = jiff::Timestamp::now().to_string();

    // The new customer has the time from the move on.
    for (start, end, parts) in [
        (
            before.as_str(),
            end.as_str(),
            &[(moved.as_str(), end.as_str())][..],
        ),
        (START, END, &[]),
        (START, &moved, &[]),
    ] {
        // The first such sensor is named, whichever other is fine.
        for sensors in [&[A][..], &[C, A]] {
            test.assert_refused(&insert(2, sensors, start, end), not_owned(A, parts))
                .await;
        }
    }
    data(test.admin(&insert(2, &[C, A], &moved, &end)).await);
    // The earlier customer no longer has the sensor.
    test.assert_refused(&insert(1, &[A], START, END), not_in_customer(A))
        .await;

    // It gets its own time back with the sensor, without the time between.
    let returned = test.move_a(1).to_string();
    let end = jiff::Timestamp::now().to_string();
    data(test.admin(&insert(1, &[A], START, &moved)).await);
    data(test.admin(&insert(1, &[A], &returned, &end)).await);
    test.assert_refused(
        &insert(1, &[A], START, &end),
        not_owned(A, &[(START, &moved), (&returned, &end)]),
    )
    .await;
    let after_move = (time(&moved) + nanosecond()).to_string();
    test.assert_refused(
        &insert(1, &[B, A], START, &after_move),
        not_owned(A, &[(START, &moved)]),
    )
    .await;
}

#[tokio::test]
async fn time_before_the_registration_and_of_a_deleted_customer_belongs_to_nobody() {
    let test = Fixture::new().await;
    put_node(&test.schema.store(), "new", Some(1), None);
    let new = "piglet.new.example.com";
    let registered = super::from_nanos(
        test.schema
            .store()
            .sensor_customers_map()
            .parts(1, new, 0..i64::MAX)
            .unwrap()
            .registered_since
            .unwrap(),
    )
    .to_string();
    let end = jiff::Timestamp::now().to_string();
    test.assert_refused(
        &insert(1, &[A, new], START, &end),
        not_owned(new, &[(&registered, &end)]),
    )
    .await;
    data(test.admin(&insert(1, &[A, new], &registered, &end)).await);

    // Once customer 1 is deleted, its time stays closed to customer 2.
    let moved = test.move_a(2).to_string();
    test.schema
        .store()
        .sensor_customers_map()
        .forget_customer(1)
        .unwrap();
    let end = jiff::Timestamp::now().to_string();
    test.assert_refused(
        &insert(2, &[A], START, &end),
        not_owned(A, &[(&moved, &end)]),
    )
    .await;
}

/// Refuses the write of the hold by giving the customer one with its ID.
fn take_id(store: &Store, id: Uuid) {
    store
        .packet_holds_map()
        .add(1, &stored_hold(id, D))
        .unwrap();
}

fn start_deletion(store: &Store, _: Uuid) {
    put_running_job(store, 1, &["a.example.com"]);
}

#[tokio::test]
async fn a_hold_that_cannot_be_stored_once_accepted_is_released() {
    for (hook, holds) in [(take_id as fn(&Store, Uuid), 1), (start_deletion, 0)] {
        let test = Fixture::new().await;
        *test.manager.on_hold.lock().unwrap() = Some(Box::new(hook));
        let res = test.admin(&insert(1, &[A, B], START, END)).await;
        if holds == 0 {
            assert_locked(&res);
        } else {
            assert_fixed_answer(&res.errors);
        }
        let (held, released) = test.manager.asked();
        assert_eq!(
            (held.as_slice(), released.as_slice()),
            (
                &[A.to_string(), B.to_string()][..],
                &[A.to_string(), B.to_string()][..],
            )
        );
        assert_eq!(test.holds(1).await.as_array().unwrap().len(), holds);
    }
}

#[tokio::test(start_paused = true)]
async fn a_sensor_that_did_not_answer_releases_too_when_a_deletion_started() {
    let test = Fixture::new().await;
    *test.manager.on_hold.lock().unwrap() = Some(Box::new(start_deletion));
    test.manager.answer(B, Answer::Silent);
    let res = test.admin(&insert(1, &[A, B], START, END)).await;
    assert_locked(&res);
    assert_eq!(test.manager.asked().1, [A, B]);
    assert_eq!(test.holds(1).await, json!([]));
}

/// The deletion is the reason to report also when no sensor accepted the hold,
/// but not that of another customer.
#[tokio::test]
async fn a_deletion_that_started_is_reported_whatever_the_sensors_answered() {
    let test = Fixture::new().await;
    test.manager
        .answer(A, Answer::Fail(|| PacketHoldFailure::NotConnected));
    *test.manager.on_hold.lock().unwrap() = Some(Box::new(|store: &Store, _| {
        put_running_job(store, 2, &["c.example.com"]);
    }));
    let res = test.admin(&insert(1, &[A], START, END)).await;
    assert_eq!(refusal(&res)["code"], "PACKET_HOLD_FAILED");

    *test.manager.on_hold.lock().unwrap() = Some(Box::new(start_deletion));
    let res = test.admin(&insert(1, &[A], START, END)).await;
    assert_locked(&res);
    // A sensor that is not connected has nothing to release.
    let calls = test.manager.calls();
    assert!(
        matches!(calls.as_slice(), [Call::Hold(..), Call::Hold(..)]),
        "{calls:?}"
    );
    assert_eq!(test.holds(1).await, json!([]));
}

/// A deletion requested between the last check for one and the write of the
/// hold starts only once the hold is stored, so the addition succeeds and the
/// deletion finds the hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_cannot_start_between_the_last_check_and_the_write() {
    let test = Arc::new(Fixture::new().await);
    let operations = Arc::clone(&test.schema.packet_hold_operations);
    let (sender, receiver) = std::sync::mpsc::channel();
    let hook = {
        let (operations, store) = (Arc::clone(&operations), Arc::clone(&test.schema.store));
        move || {
            assert!(operations.deletion_start_is_blocked());
            // What the deletion does to start. It reports how many holds were
            // stored by then.
            let deletion = std::thread::spawn(move || {
                let _guard = operations.block_deletion_start();
                let store = store.read().unwrap();
                let stored = store.packet_holds_map().list(1).unwrap().len();
                start_deletion(&store, Uuid::nil());
                stored
            });
            sender.send(deletion).unwrap();
        }
    };
    *operations.before_store.lock().unwrap() = Some(Box::new(hook));
    let id = inserted(&data(test.admin(&insert(1, &[A], START, END)).await));
    let deletion = receiver.recv().unwrap();
    assert_eq!(deletion.join().unwrap(), 1);
    assert_eq!(test.holds(1).await[0]["id"], id);
    assert_locked(&test.admin(&insert(1, &[A], START, END)).await);
    assert!(!operations.deletion_start_is_blocked());
}

#[tokio::test]
async fn a_removal_asks_each_sensor_to_release_wherever_it_is_now() {
    let test = Fixture::new().await;
    let id = test.insert(&[A, B]).await;
    let gone = test.insert(&[A]).await;
    let kept = inserted(&data(test.admin(&insert(2, &[C], START, END)).await));
    test.manager.calls();

    // One sensor moved, the other is not reached, and the lists cannot be sent.
    test.move_a(2);
    test.manager
        .failing_releases
        .lock()
        .unwrap()
        .insert(B.to_string());
    test.manager.fails_to_send.store(true, Ordering::SeqCst);
    assert_eq!(
        data(test.admin(&remove(1, &id)).await),
        json!({ "removePacketHold": id })
    );
    let uuid = Uuid::parse_str(&id).unwrap();
    assert_eq!(
        test.manager.calls(),
        [
            Call::Release(A.to_string(), uuid),
            Call::Release(B.to_string(), uuid),
            Call::Changed(vec![A.to_string(), B.to_string()], [1, 1]),
        ]
    );

    // The node of the sensor was removed.
    test.schema.store().node_map().remove(test.node_a).unwrap();
    data(test.admin(&remove(1, &gone)).await);
    assert_eq!(test.manager.calls().len(), 2);
    assert_eq!(test.holds(1).await, json!([]));
    assert_eq!(test.holds(2).await[0]["id"], kept);

    // A hold that is gone, never was, or is another customer's.
    for unknown in [id.as_str(), kept.as_str(), "7", ""] {
        test.assert_refused(&remove(1, unknown), code("PACKET_HOLD_NOT_FOUND"))
            .await;
    }

    // An addition succeeds too if the lists cannot be sent.
    test.insert(&[B]).await;
}

#[tokio::test(start_paused = true)]
async fn a_removal_ends_if_a_sensor_never_answers_the_release() {
    let test = Fixture::new().await;
    let id = test.insert(&[A, B]).await;
    let silent = [A, B].map(ToString::to_string);
    test.manager.silent_releases.lock().unwrap().extend(silent);
    let started = Instant::now();
    data(test.admin(&remove(1, &id)).await);
    assert!(started.elapsed() < ANSWER_TIMEOUT + Duration::from_secs(1));
}

#[tokio::test]
async fn administrators_write_and_all_four_roles_read_their_own_customers() {
    for (role, scope, writes) in [
        (Role::SystemAdministrator, None, true),
        (Role::SecurityAdministrator, Some(vec![1]), true),
        (Role::SecurityManager, Some(vec![1]), false),
        (Role::SecurityMonitor, Some(vec![1]), false),
    ] {
        let test = Fixture::new().await;
        let own = test.insert(&[A]).await;
        let other = inserted(&data(test.admin(&insert(2, &[C], START, END)).await));
        let run = |query: String| {
            let scope = scope.clone();
            let schema = &test.schema;
            async move { schema.execute_as_scoped_user(&query, role, scope).await }
        };
        assert_eq!(
            data(run(list(1)).await)["packetHolds"],
            test.holds(1).await,
            "{role:?}"
        );
        test.manager.calls();

        // The caller's own customer.
        if writes {
            data(run(insert(1, &[B], START, END)).await);
            data(run(remove(1, &own)).await);
            assert_eq!(test.holds(1).await[0]["sensors"], json!([B]));
            assert_eq!(test.holds(1).await.as_array().unwrap().len(), 1);
        } else {
            for mutation in [insert(1, &[B], START, END), remove(1, &own)] {
                assert_message(&run(mutation).await, "Forbidden");
            }
            assert_eq!(test.holds(1).await[0]["id"], own);
            assert_eq!(test.manager.calls(), []);
        }

        // Another customer.
        test.manager.calls();
        let queries = [list(2), insert(2, &[C], START, END), remove(2, &other)];
        if scope.is_some() {
            for query in queries {
                assert_message(&run(query).await, "Forbidden");
            }
            assert_eq!(test.holds(2).await[0]["id"], other);
            assert_eq!(test.manager.calls(), []);
        } else {
            for query in queries {
                data(run(query).await);
            }
            assert_ne!(test.holds(2).await[0]["id"], other);
        }
        // The hold of another customer does not exist for the caller's own.
        if writes {
            let holds = test.holds(2).await;
            let id = holds[0]["id"].as_str().unwrap();
            assert_eq!(
                refusal(&run(remove(1, id)).await),
                code("PACKET_HOLD_NOT_FOUND")
            );
            assert_eq!(test.holds(2).await, holds);
        }
    }
}

#[tokio::test]
async fn changes_of_one_customer_run_one_at_a_time_and_do_not_hold_up_another() {
    let test = Arc::new(Fixture::new().await);
    let gate = Arc::new(Semaphore::new(0));
    test.manager.answer(A, Answer::AcceptAfter(gate.clone()));
    let first = test.spawn(insert(1, &[A], START, END));
    test.asked_to_hold(&[A]).await;
    let second = test.spawn(insert(1, &[B], START, END));
    test.operations(1, 2).await;
    let kept = Uuid::from_u128(7);
    test.schema
        .store()
        .packet_holds_map()
        .add(1, &stored_hold(kept, B))
        .unwrap();
    let removal = test.spawn(remove(1, &kept.to_string()));
    test.operations(1, 3).await;

    // Another customer's changes complete meanwhile, and nothing of the
    // waiting ones is sent.
    let other = inserted(&data(test.admin(&insert(2, &[C], START, END)).await));
    data(test.admin(&remove(2, &other)).await);
    let sensors: Vec<_> = test
        .manager
        .calls()
        .into_iter()
        .map(|call| match call {
            Call::Hold(sensor, ..) | Call::Release(sensor, _) => sensor,
            Call::Changed(sensors, _) => sensors.concat(),
            Call::Status(_) => panic!("{call:?}"),
        })
        .collect();
    assert_eq!(sensors, [A, C, C, C, C]);
    assert_eq!(test.holds(1).await.as_array().unwrap().len(), 1);

    gate.add_permits(1);
    data(first.await.unwrap());
    data(second.await.unwrap());
    data(removal.await.unwrap());
    let calls = test.manager.calls();
    // What the first sends after its hold is stored comes before the second.
    assert!(
        matches!(
            calls.as_slice(),
            [
                Call::Changed(first, [2, 0]),
                Call::Hold(second, ..),
                Call::Changed(_, [3, 0]),
                Call::Release(..),
                Call::Changed(_, [2, 0]),
            ] if first == &[A] && second == B
        ),
        "{calls:?}"
    );
    test.operations(1, 0).await;
}

#[tokio::test]
async fn an_addition_whose_caller_disconnects_stores_or_releases_the_hold() {
    for (accepts, holds) in [(true, 1), (false, 0)] {
        let test = Arc::new(Fixture::new().await);
        let gate = Arc::new(Semaphore::new(0));
        let answer = if accepts {
            Answer::AcceptAfter(gate.clone())
        } else {
            Answer::FailAfter(gate.clone())
        };
        test.manager.answer(A, answer);
        let caller = test.spawn(insert(1, &[A, B], START, END));
        test.asked_to_hold(&[A, B]).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(test.holds(1).await, json!([]));

        // The gate of the maintenance is not closed before the change is done.
        let maintenance = test.schema.maintenance_gate.clone();
        let mut closing = std::pin::pin!(maintenance.close());
        assert!(futures::poll!(closing.as_mut()).is_pending());
        gate.add_permits(1);
        closing.await;
        let calls = test.manager.calls();
        assert_eq!(test.holds(1).await.as_array().unwrap().len(), holds);
        let last = calls.last().unwrap();
        if accepts {
            assert!(matches!(last, Call::Changed(_, [1, 0])), "{calls:?}");
        } else {
            assert!(
                matches!(last, Call::Release(sensor, _) if sensor == B),
                "{calls:?}"
            );
        }
    }
}

/// The caller gets the fixed text, which names nothing of the store, and no
/// sensor is told of a hold that is still there.
#[tokio::test]
async fn a_hold_that_cannot_be_read_fails_with_the_fixed_text() {
    let id = Uuid::from_u128(7);
    let test = Fixture::prepared(|data_dir| put_unreadable_hold(data_dir, id)).await;
    for query in [list(1), remove(1, &id.to_string())] {
        assert_fixed_answer(&test.admin(&query).await.errors);
    }
    assert_eq!(test.manager.calls(), []);
    // The holds of another customer can still be read.
    test.schema
        .store()
        .packet_holds_map()
        .add(2, &stored_hold(id, C))
        .unwrap();
    assert_eq!(test.holds(2).await[0]["id"], id.to_string());
}

/// The change is stored by then, so it succeeds.
#[tokio::test(start_paused = true)]
async fn a_change_succeeds_if_the_manager_never_returns_when_told_of_it() {
    let test = Fixture::new().await;
    test.manager.hangs_on_change.store(true, Ordering::SeqCst);
    let id = test.insert(&[A]).await;
    assert_eq!(test.holds(1).await[0]["id"], id);
    data(test.admin(&remove(1, &id)).await);
    assert_eq!(test.holds(1).await, json!([]));
}

#[tokio::test]
async fn an_addition_that_panics_answers_with_the_fixed_text() {
    let test = Fixture::new().await;
    let kept = test.insert(&[B]).await;
    *test.manager.on_hold.lock().unwrap() = Some(Box::new(|_: &Store, _| {
        panic!("the agent manager panicked")
    }));
    let res = test.admin(&insert(1, &[A], START, END)).await;
    assert_fixed_answer(&res.errors);
    // Nothing is stored, and the next change of the customer runs.
    assert_eq!(test.holds(1).await.as_array().unwrap().len(), 1);
    data(test.admin(&remove(1, &kept)).await);
    assert_eq!(test.holds(1).await, json!([]));
}

/// A change that panics, as an agent manager can make it, ends its request
/// with the fixed text and leaves the customer's lock free.
#[tokio::test]
async fn an_operation_that_panics_gives_no_result_and_frees_the_lock() {
    let operations = Arc::new(super::PacketHoldOperations::default());
    let panicking = {
        let operations = Arc::clone(&operations);
        async move {
            let _guard = operations.lock(1).await;
            panic!("the agent manager panicked");
        }
    };
    let ended: Option<()> = operations.run(panicking).await;
    assert_eq!(ended, None);
    operations.finish().await;
    assert_eq!(operations.users(1), 0);
    assert_eq!(operations.run(async { 7 }).await, Some(7));
}

#[tokio::test]
async fn writes_wait_for_a_customer_data_deletion_and_reads_do_not() {
    let test = Fixture::new().await;
    let id = test.insert(&[A]).await;
    let before = test.holds(1).await;
    test.manager.calls();
    let mutations = [insert(1, &[A], START, END), remove(1, &id)];
    for put_job in [put_running_job, put_stopped_job] {
        put_job(&test.schema.store(), 1, &["a.example.com"]);
        for mutation in &mutations {
            let res = test.admin(mutation).await;
            assert_locked(&res);
            assert!(res.errors[0].message.contains("packet holds"), "{res:?}");
        }
        assert_eq!(test.manager.calls(), []);
        assert_eq!(test.holds(1).await, before);
        // The other customer is not being deleted.
        let other = inserted(&data(test.admin(&insert(2, &[C], START, END)).await));
        data(test.admin(&remove(2, &other)).await);
        test.manager.calls();
    }
    put_completed_job(&test.schema.store(), 1, &["a.example.com"]);
    for mutation in &mutations {
        data(test.admin(mutation).await);
    }
    assert_eq!(test.holds(1).await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_new_hold_refuses_a_marked_sensor_and_accepts_an_unmarked_one() {
    let test = Fixture::new().await;
    crate::graphql::run_test_support::mark_restored_sensor(&test.schema.store(), A, None);
    test.assert_refused(
        &insert(1, &[A], START, END),
        json!({ "code": "PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER", "sensor": A }),
    )
    .await;
    test.insert(&[B]).await;
}

#[tokio::test]
async fn restored_sensor_holds_stay_closed_through_rename_and_open_only_for_the_new_owner() {
    for explicit in [false, true] {
        let test = Fixture::new().await;
        let now = review_database::timestamp::to_i64_nanos(jiff::Timestamp::now()).unwrap();
        let moved = crate::graphql::run_test_support::mark_restored_sensor(
            &test.schema.store(),
            A,
            explicit.then_some(now),
        );
        let mut sensor = A;
        let start = super::from_nanos(moved - 1).to_string();
        let end = super::from_nanos(moved + 1).to_string();
        for stage in 0..4 {
            if stage > 0 {
                let store = test.schema.store();
                let (node, _, _) = store.node_map().get_by_id(test.node_a).unwrap().unwrap();
                let old = NodeUpdate::from(node.clone());
                let mut new = NodeUpdate::from(node);
                match stage {
                    1 => new.profile.as_mut().unwrap().description = "changed".into(),
                    2 => {
                        new.name = Some("renamed".into());
                        new.profile.as_mut().unwrap().hostname = "renamed.example.com".into();
                        sensor = "piglet.renamed.example.com";
                    }
                    3 => new.profile.as_mut().unwrap().customer_id = 2,
                    _ => unreachable!(),
                }
                store.node_map().update(test.node_a, &old, &new).unwrap();
            }
            for customer in [1, 2, 3] {
                let response = test
                    .schema
                    .execute_as_scoped_user(
                        &insert(customer, &[sensor], &start, &end),
                        Role::SecurityAdministrator,
                        Some(vec![customer]),
                    )
                    .await;
                assert_eq!(response.errors.len(), 1, "{response:?}");
                assert_eq!(
                    refusal(&response)["code"],
                    if stage == 3 && customer == 2 {
                        "PACKET_HOLD_RANGE_NOT_OWNED"
                    } else {
                        "PACKET_HOLD_SENSOR_NOT_IN_CUSTOMER"
                    },
                );
                assert_eq!(test.manager.calls(), []);
                assert_eq!(test.holds(customer).await, json!([]));
            }
        }
        let since = test
            .schema
            .store()
            .sensor_customers_map()
            .parts(2, sensor, 0..i64::MAX)
            .unwrap()
            .parts[0]
            .start;
        let response = test
            .schema
            .execute_as_scoped_user(
                &insert(
                    2,
                    &[sensor],
                    &super::from_nanos(since).to_string(),
                    &super::from_nanos(since + 1).to_string(),
                ),
                Role::SecurityAdministrator,
                Some(vec![2]),
            )
            .await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert_eq!(test.holds(2).await.as_array().unwrap().len(), 1);
        let calls = test.manager.calls();
        assert!(
            matches!(calls.as_slice(), [Call::Hold(held, ..), Call::Changed(changed, [0, 1])]
            if held == sensor && changed == &[sensor])
        );
    }
}
