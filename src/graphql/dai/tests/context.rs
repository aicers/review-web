//! The operator context of devices: the edits of the tags, owner,
//! criticality and memo, the choices of a merge, the import columns, the
//! filters and the list of tags.

use async_graphql::{Request, Response, Variables};
use review_protocol::types::DaiObservationKind as Kind;
use serde_json::{Value, json};

use super::accounts::assert_refusal;
use super::devices::{collecting, device_of_mac};
use super::operator::during_import;
use super::{CUSTOMER, OTHER, ack, apply_all, code, data, extension, mac_text, sensor};
use crate::graphql::{Role, RoleGuard, TestSchema};

const NO_SUCH_DEVICE: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
const NO_SUCH_DEVICE_EITHER: &str = "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f5";

/// How a request gives its input object.
#[derive(Clone, Copy, Debug)]
enum Given {
    Literal,
    Variable,
}

const BOTH: [Given; 2] = [Given::Literal, Given::Variable];

/// Returns `value` as a GraphQL literal, its strings under `criticality` and
/// `criticalities` being enum values if `enums`.
fn literal(value: &Value, enums: bool) -> String {
    match value {
        Value::Object(fields) => {
            let fields: Vec<String> = fields
                .iter()
                .map(|(name, value)| {
                    let text = literal(value, enums);
                    let text = if enums && name.starts_with("criticalit") {
                        text.replace('"', "")
                    } else {
                        text
                    };
                    format!("{name}: {text}")
                })
                .collect();
            format!("{{ {} }}", fields.join(", "))
        }
        Value::Array(values) => {
            let values: Vec<String> = values.iter().map(|value| literal(value, enums)).collect();
            format!("[{}]", values.join(", "))
        }
        scalar => scalar.to_string(),
    }
}

/// Runs the operation `kind` with the one field `field`, `INPUT` in it being
/// `input` of the type `input_type`, as `given` says.
async fn run(
    schema: &TestSchema,
    given: Given,
    (kind, field): (&str, &str),
    (input_type, input): (&str, &Value),
) -> Response {
    let request = match given {
        Given::Literal => {
            let input = literal(input, !input_type.contains("DaiImportRow"));
            Request::new(format!("{kind} {{ {} }}", field.replace("INPUT", &input)))
        }
        Given::Variable => Request::new(format!(
            "{kind}($input: {input_type}) {{ {} }}",
            field.replace("INPUT", "$input")
        ))
        .variables(Variables::from_json(json!({ "input": input }))),
    };
    let request =
        schema.request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None);
    schema.schema.execute(request).await
}

async fn set(
    schema: &TestSchema,
    given: Given,
    device: &str,
    version: &Value,
    input: &Value,
) -> Response {
    let field = format!(
        r#"setDaiDeviceContext(customerId: "{CUSTOMER}", deviceId: "{device}", version: {version}, input: INPUT)"#
    );
    run(
        schema,
        given,
        ("mutation", &field),
        ("DaiDeviceContextInput!", input),
    )
    .await
}

async fn update(schema: &TestSchema, given: Given, devices: &[&str], input: &Value) -> Response {
    let field = format!(
        r#"updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: {devices:?}, input: INPUT)"#
    );
    run(
        schema,
        given,
        ("mutation", &field),
        ("DaiDeviceContextsInput!", input),
    )
    .await
}

async fn merge(
    schema: &TestSchema,
    given: Given,
    survivor: &str,
    others: &[&str],
    context: &Value,
) -> Response {
    let field = format!(
        r#"mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: {others:?}, context: INPUT)"#
    );
    run(
        schema,
        given,
        ("mutation", &field),
        ("DaiMergeContextInput", context),
    )
    .await
}

/// Imports `rows`, and returns the results.
async fn import(schema: &TestSchema, given: Given, rows: &Value) -> Vec<Value> {
    let field = format!(
        r#"importDaiDevices(customerId: "{CUSTOMER}", rows: INPUT) {{
            outcome deviceId error {{ reason message deviceIds }}
        }}"#
    );
    let res = run(
        schema,
        given,
        ("mutation", &field),
        ("[DaiImportRowInput!]!", rows),
    )
    .await;
    match ok(res)["importDaiDevices"].take() {
        Value::Array(results) => results,
        other => panic!("an import returns its results: {other}"),
    }
}

/// Returns the data of `res`, asserting it has no error.
fn ok(res: Response) -> Value {
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().unwrap()
}

/// Returns the one error of `res`.
fn refusal(res: Response) -> async_graphql::ServerError {
    assert_eq!(res.errors.len(), 1, "{:?}", res.errors);
    res.errors.into_iter().next().unwrap()
}

/// Returns the ids of `count` observed devices, without an asset id.
fn observed(schema: &TestSchema, count: u8) -> Vec<String> {
    let (mut agent, _) = collecting(schema);
    let store = schema.store();
    agent.send(
        &store,
        (1..=count)
            .map(|n| ack(agent.at(1), &format!("10.0.0.{n}"), n))
            .collect(),
    );
    agent.reach(&store, &[Kind::DhcpLease], agent.at(10));
    apply_all(&store);
    (1..=count).map(|n| device_of_mac(&store, n)).collect()
}

/// Returns the version, tags, owner, criticality and memo of `device`,
/// asserting the list, the by-id read and the detail agree on them.
async fn read(schema: &TestSchema, device: &str) -> Value {
    let value = data(
        schema,
        &format!(
            r#"{{
                daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
                    deviceId version tags owner criticality memo
                }}
                daiDevicesById(customerId: "{CUSTOMER}", deviceIds: ["{device}"]) {{
                    device {{ deviceId tags owner criticality }}
                }}
                daiDevices(customerId: "{CUSTOMER}", first: 100) {{
                    nodes {{ deviceId tags owner criticality }}
                }}
            }}"#
        ),
    )
    .await;
    let mut detail = value["daiDevice"].clone();
    let listed = value["daiDevices"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["deviceId"] == detail["deviceId"])
        .unwrap();
    for name in ["deviceId", "tags", "owner", "criticality"] {
        assert_eq!(listed[name], detail[name], "{name}");
        assert_eq!(
            value["daiDevicesById"][0]["device"][name], detail[name],
            "{name}"
        );
    }
    detail.as_object_mut().unwrap().remove("deviceId");
    detail
}

/// Returns the four values of `device` as `[tags, owner, criticality, memo]`.
async fn values(schema: &TestSchema, device: &str) -> Value {
    let read = read(schema, device).await;
    json!([
        read["tags"],
        read["owner"],
        read["criticality"],
        read["memo"]
    ])
}

/// Sets the values `input` gives on `device`, whatever its version.
async fn give(schema: &TestSchema, device: &str, input: &Value) {
    let version = read(schema, device).await["version"].clone();
    ok(set(schema, Given::Variable, device, &version, input).await);
}

fn full() -> Value {
    json!({ "tags": ["b", "a"], "owner": "Kim", "criticality": "CRITICAL", "memo": "rack 3" })
}

/// Returns `count` tags of `length` characters of three bytes.
fn tags(count: usize, length: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("{n:0>2}{}", "가".repeat(length - 2)))
        .collect()
}

#[tokio::test]
async fn an_edit_keeps_what_is_left_out_and_clears_null_and_empty_values() {
    let schema = TestSchema::new().await;
    let device = observed(&schema, 1).remove(0);
    let stored = json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]);
    for given in BOTH {
        for (input, expected) in [
            (json!({}), stored.clone()),
            (
                json!({ "tags": null }),
                json!([[], "Kim", "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "tags": [] }),
                json!([[], "Kim", "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "tags": [" c ", "", "C", "B"] }),
                json!([["B", "c"], "Kim", "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "owner": null }),
                json!([["a", "b"], null, "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "owner": " " }),
                json!([["a", "b"], null, "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "owner": " Lee " }),
                json!([["a", "b"], "Lee", "CRITICAL", "rack 3"]),
            ),
            (
                json!({ "criticality": null }),
                json!([["a", "b"], "Kim", null, "rack 3"]),
            ),
            (
                json!({ "criticality": "LOW" }),
                json!([["a", "b"], "Kim", "LOW", "rack 3"]),
            ),
            (
                json!({ "memo": null }),
                json!([["a", "b"], "Kim", "CRITICAL", ""]),
            ),
            (
                json!({ "memo": "" }),
                json!([["a", "b"], "Kim", "CRITICAL", ""]),
            ),
            (
                json!({ "memo": "rack 4" }),
                json!([["a", "b"], "Kim", "CRITICAL", "rack 4"]),
            ),
        ] {
            give(&schema, &device, &full()).await;
            let version = read(&schema, &device).await["version"].clone();
            let value = ok(set(&schema, given, &device, &version, &input).await);
            assert_eq!(
                values(&schema, &device).await,
                expected,
                "{given:?} {input}"
            );
            // The version returned is the stored one, and the next edit
            // takes it.
            let returned = &value["setDaiDeviceContext"];
            assert_eq!(*returned, read(&schema, &device).await["version"]);
            assert_eq!(*returned == version, expected == stored, "{input}");
            ok(set(
                &schema,
                given,
                &device,
                returned,
                &json!({ "memo": "next" }),
            )
            .await);
        }
    }
}

#[tokio::test]
async fn a_declared_variable_that_is_not_sent_is_null_inside_an_input_object() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 3);
    let send = async |field: String| {
        let request = Request::new(format!("mutation($owner: String) {{ {field} }}"));
        let request =
            schema.request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None);
        ok(schema.schema.execute(request).await)
    };
    let cleared = json!([["a", "b"], null, "CRITICAL", "rack 3"]);
    for id in &ids {
        give(&schema, id, &full()).await;
    }

    let version = read(&schema, &ids[0]).await["version"].clone();
    send(format!(
        r#"setDaiDeviceContext(customerId: "{CUSTOMER}", deviceId: "{}", version: {version}, input: {{ owner: $owner }})"#,
        ids[0]
    ))
    .await;
    assert_eq!(values(&schema, &ids[0]).await, cleared);

    send(format!(
        r#"updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{}"], input: {{ owner: $owner }})"#,
        ids[1]
    ))
    .await;
    assert_eq!(values(&schema, &ids[1]).await, cleared);

    // The third device still has an owner, so only a choice of none gives
    // the survivor none.
    send(format!(
        r#"mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"], context: {{ owner: $owner }})"#,
        ids[0], ids[2]
    ))
    .await;
    assert_eq!(values(&schema, &ids[0]).await, cleared);
}

#[tokio::test]
async fn an_edit_is_one_entry_follows_an_old_id_and_refuses_an_old_version() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    ok(merge(&schema, Given::Variable, &ids[0], &[&ids[1]], &Value::Null).await);
    let version = read(&schema, &ids[0]).await["version"].clone();

    let value = ok(set(&schema, Given::Variable, &ids[1], &version, &full()).await);
    let stored = read(&schema, &ids[0]).await;
    let old: u64 = version.as_str().unwrap().parse().unwrap();
    assert_eq!(stored["version"], json!((old + 1).to_string()));
    assert_eq!(value["setDaiDeviceContext"], stored["version"]);
    let changes = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{}") {{ changes {{ source fields {{ path before after }} }} }} }}"#,
            ids[0]
        ),
    )
    .await;
    let entry = changes["daiDevice"]["changes"]
        .as_array()
        .unwrap()
        .last()
        .unwrap();
    assert_eq!(entry["source"], json!("OPERATOR"));
    let mut fields = entry["fields"].as_array().unwrap().clone();
    fields.sort_unstable_by_key(|field| field["path"].to_string());
    assert_eq!(
        fields,
        [
            json!({ "path": "criticality", "before": "null", "after": r#""critical""# }),
            json!({ "path": "memo", "before": "null", "after": r#""rack 3""# }),
            json!({ "path": "owner", "before": "null", "after": r#""Kim""# }),
            json!({ "path": "tags", "before": "null", "after": r#"["a","b"]"# }),
        ]
    );

    // An old version is refused, also if the values would change nothing.
    for input in [json!({ "owner": "Lee" }), full(), json!({})] {
        let error = refusal(set(&schema, Given::Variable, &ids[0], &version, &input).await);
        assert_refusal(
            &error,
            "stale version",
            &json!({ "code": "STALE_VERSION", "storedVersion": stored["version"] }),
            &["Lee", "Kim"],
        );
    }
    // An unknown and a malformed id are refused as by the other mutations.
    for id in [NO_SUCH_DEVICE, "printer"] {
        let error = refusal(set(&schema, Given::Variable, id, &version, &full()).await);
        assert!(error.message.contains(id), "{}", error.message);
        assert_eq!(code(&error), None);
    }
    assert_eq!(read(&schema, &ids[0]).await, stored);
}

#[tokio::test]
async fn each_limit_is_accepted_and_one_above_it_is_refused_in_the_edits_and_a_merge() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 3);
    let owner = |length: usize| "이".repeat(length);
    give(
        &schema,
        &ids[0],
        &json!({ "tags": tags(20, 64), "owner": owner(128) }),
    )
    .await;
    ok(update(
        &schema,
        Given::Variable,
        &[&ids[1]],
        &json!({ "addTags": tags(20, 64), "removeTags": [], "owner": owner(128) }),
    )
    .await);
    let stored = values(&schema, &ids[0]).await;
    assert_eq!(stored, json!([tags(20, 64), owner(128), null, ""]));
    assert_eq!(values(&schema, &ids[1]).await, stored);

    let version = read(&schema, &ids[0]).await["version"].clone();
    for (input, message, code) in [
        (
            json!({ "tags": tags(21, 3) }),
            "a device has at most 20 tags, not 21",
            "TAG_LIMIT_EXCEEDED",
        ),
        (
            json!({ "tags": tags(1, 65) }),
            "a tag has at most 64 characters, not 65",
            "TAG_TOO_LONG",
        ),
        (
            json!({ "owner": owner(129) }),
            "an owner has at most 128 characters, not 129",
            "OWNER_TOO_LONG",
        ),
    ] {
        let extensions = json!({ "code": code });
        for given in BOTH {
            for res in [
                set(&schema, given, &ids[0], &version, &input).await,
                merge(&schema, given, &ids[0], &[&ids[1]], &input).await,
            ] {
                assert_refusal(&refusal(res), message, &extensions, &["가", "이"]);
            }
        }
        // The bulk edit has the same limits of a tag, added or removed, and
        // of the owner.
        let bulk = match code {
            "TAG_TOO_LONG" => vec![
                json!({ "addTags": input["tags"] }),
                json!({ "removeTags": input["tags"] }),
            ],
            "OWNER_TOO_LONG" => vec![input],
            _ => Vec::new(),
        };
        for input in bulk {
            let res = update(&schema, Given::Variable, &[&ids[0], &ids[2]], &input).await;
            assert_refusal(&refusal(res), message, &extensions, &["가", "이"]);
        }
    }
    assert_eq!(read(&schema, &ids[0]).await["version"], version);
    assert_eq!(values(&schema, &ids[0]).await, stored);
    assert_eq!(values(&schema, &ids[1]).await, stored);
    assert_eq!(values(&schema, &ids[2]).await, json!([[], null, null, ""]));

    // The choices of a merge take each limit too.
    let context = json!({ "tags": tags(20, 64), "owner": owner(128) });
    ok(merge(&schema, Given::Variable, &ids[2], &[&ids[0]], &context).await);
    assert_eq!(values(&schema, &ids[2]).await, stored);
}

#[tokio::test]
async fn a_bulk_edit_keeps_what_is_left_out_and_clears_null_and_empty_values() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    for given in BOTH {
        for (input, first, second) in [
            (
                json!({}),
                json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]),
                json!([[], null, null, ""]),
            ),
            (
                json!({ "addTags": null, "removeTags": null }),
                json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]),
                json!([[], null, null, ""]),
            ),
            (
                json!({ "addTags": [], "removeTags": [] }),
                json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]),
                json!([[], null, null, ""]),
            ),
            (
                json!({ "addTags": ["B", "c"], "removeTags": ["A", "x"] }),
                json!([["b", "c"], "Kim", "CRITICAL", "rack 3"]),
                json!([["B", "c"], null, null, ""]),
            ),
            (
                json!({ "owner": null }),
                json!([["a", "b"], null, "CRITICAL", "rack 3"]),
                json!([[], null, null, ""]),
            ),
            (
                json!({ "owner": "" }),
                json!([["a", "b"], null, "CRITICAL", "rack 3"]),
                json!([[], null, null, ""]),
            ),
            (
                json!({ "owner": "Lee", "criticality": "NORMAL" }),
                json!([["a", "b"], "Lee", "NORMAL", "rack 3"]),
                json!([[], "Lee", "NORMAL", ""]),
            ),
            (
                json!({ "criticality": null }),
                json!([["a", "b"], "Kim", null, "rack 3"]),
                json!([[], null, null, ""]),
            ),
        ] {
            give(&schema, &ids[0], &full()).await;
            let empty = json!({ "tags": null, "owner": null, "criticality": null, "memo": null });
            give(&schema, &ids[1], &empty).await;
            let value = ok(update(&schema, given, &[&ids[0], &ids[1]], &input).await);
            assert_eq!(value, json!({ "updateDaiDeviceContexts": true }));
            assert_eq!(values(&schema, &ids[0]).await, first, "{given:?} {input}");
            assert_eq!(values(&schema, &ids[1]).await, second, "{given:?} {input}");
        }
    }
}

#[tokio::test]
async fn a_refused_bulk_edit_lists_every_device_at_fault_as_given_and_changes_none() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 5);
    give(&schema, &ids[0], &json!({ "tags": tags(20, 3) })).await;
    give(&schema, &ids[1], &json!({ "tags": tags(19, 3) })).await;
    give(&schema, &ids[2], &json!({ "tags": tags(20, 3) })).await;
    // The old id of the third device names it too.
    ok(merge(&schema, Given::Variable, &ids[2], &[&ids[4]], &json!({})).await);
    let mut before = Vec::new();
    for id in &ids {
        before.push(read(&schema, id).await);
    }
    let first = ids[0].to_uppercase();
    let unknown = NO_SUCH_DEVICE.to_uppercase();

    // Several unknown ids, one of them given twice.
    let error = refusal(
        update(
            &schema,
            Given::Literal,
            &[
                &unknown,
                &ids[3],
                NO_SUCH_DEVICE_EITHER,
                &first,
                NO_SUCH_DEVICE,
            ],
            &json!({ "addTags": ["secret-tag"], "owner": "Secret Owner" }),
        )
        .await,
    );
    assert_refusal(
        &error,
        &format!(
            "no device has id {NO_SUCH_DEVICE}, {NO_SUCH_DEVICE_EITHER}, and devices {} would have more than 20 tags",
            ids[0]
        ),
        &json!({
            "code": "UNKNOWN_DAI_DEVICE",
            "deviceIds": [unknown, NO_SUCH_DEVICE_EITHER],
        }),
        &["secret-tag", "Secret Owner"],
    );

    // Several devices over the limit; one at 19 tags takes one more.
    let error = refusal(
        update(
            &schema,
            Given::Variable,
            &[&first, &ids[1], &ids[3], &ids[4]],
            &json!({ "addTags": ["secret-tag"], "owner": "Secret Owner" }),
        )
        .await,
    );
    assert_refusal(
        &error,
        &format!(
            "devices {}, {} would have more than 20 tags",
            ids[0], ids[4]
        ),
        &json!({ "code": "TAG_LIMIT_EXCEEDED", "deviceIds": [first, ids[4]] }),
        &["secret-tag", "Secret Owner"],
    );

    // The same tag added and removed.
    let error = refusal(
        update(
            &schema,
            Given::Variable,
            &[&ids[3]],
            &json!({ "addTags": ["x", "Secret-Tag"], "removeTags": [" secret-tag "] }),
        )
        .await,
    );
    assert_refusal(
        &error,
        "a tag is both added and removed",
        &json!({ "code": "TAG_ADDED_AND_REMOVED" }),
        &["ecret-"],
    );

    // A malformed id.
    let error = refusal(
        update(
            &schema,
            Given::Variable,
            &[&ids[3], "printer"],
            &json!({ "owner": "Secret Owner" }),
        )
        .await,
    );
    assert!(error.message.contains("printer"), "{}", error.message);
    assert_eq!(code(&error), None);

    for (id, before) in ids.iter().zip(before) {
        assert_eq!(read(&schema, id).await, before);
    }

    // A device at the limit gains one tag as it loses another.
    let input = json!({ "addTags": ["zz"], "removeTags": [tags(1, 3)[0]] });
    ok(update(&schema, Given::Variable, &[&ids[0]], &input).await);
    let stored = values(&schema, &ids[0]).await;
    assert_eq!(stored[0].as_array().unwrap().len(), 20);
    assert!(stored[0].as_array().unwrap().contains(&json!("zz")));
}

#[tokio::test]
async fn a_bulk_edit_takes_1000_devices_and_changes_a_repeated_one_once() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 1);
    let device = ids[0].as_str();
    // The list `read` checks has more devices than one page here.
    let version = async || {
        let query = format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{ version }} }}"#
        );
        let value = data(&schema, &query).await;
        let version = value["daiDevice"]["version"].as_str().unwrap();
        version.parse::<u64>().unwrap()
    };
    let before = version().await;

    let input = json!({ "addTags": ["a"] });
    let error = refusal(update(&schema, Given::Variable, &vec![device; 1001], &input).await);
    assert!(
        error.message.contains("1000") && error.message.contains("1001"),
        "{}",
        error.message
    );
    assert_eq!(code(&error), None);
    assert_eq!(version().await, before);

    let rows: Vec<Value> = (1..1000)
        .map(|n| json!({ "assetId": format!("A-{n}"), "macs": [], "fixedIps": [] }))
        .collect();
    let imported = import(&schema, Given::Variable, &json!(rows)).await;
    let mut devices: Vec<&str> = imported
        .iter()
        .map(|result| result["deviceId"].as_str().unwrap())
        .collect();
    devices.push(device);
    assert_eq!(devices.len(), 1000);
    ok(update(&schema, Given::Variable, &devices, &input).await);
    assert_eq!(
        data(&schema, &device_tags(CUSTOMER)).await,
        json!({ "daiDeviceTags": [{ "tag": "a", "deviceCount": 1000 }] })
    );
    assert_eq!(version().await, before + 1);

    let input = json!({ "addTags": ["b"] });
    ok(update(&schema, Given::Variable, &[device, device], &input).await);
    assert_eq!(version().await, before + 2);
}

#[tokio::test]
async fn a_merge_without_choices_takes_what_the_devices_agree_on() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 24);
    let mut devices = ids.chunks(2);
    for given in BOTH {
        for context in [Value::Null, json!({}), json!({ "tags": null })] {
            // Equal values, and the tags of both, spelled as on the survivor.
            let [survivor, other] = devices.next().unwrap() else {
                panic!("a chunk is two devices");
            };
            give(&schema, survivor, &full()).await;
            let mut same = full();
            same["tags"] = json!(["B", "c"]);
            give(&schema, other, &same).await;
            let value = ok(merge(&schema, given, survivor, &[other], &context).await);
            assert_eq!(value, json!({ "mergeDaiDevices": survivor }));
            assert_eq!(
                values(&schema, survivor).await,
                json!([["a", "b", "c"], "Kim", "CRITICAL", "rack 3"])
            );

            // Values only the absorbed device has.
            let [survivor, other] = devices.next().unwrap() else {
                panic!("a chunk is two devices");
            };
            give(&schema, other, &full()).await;
            ok(merge(&schema, given, survivor, &[other], &context).await);
            assert_eq!(
                values(&schema, survivor).await,
                json!([["a", "b"], "Kim", "CRITICAL", "rack 3"])
            );
        }
    }

    // The argument itself may be left out.
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    give(&schema, &ids[1], &full()).await;
    data(
        &schema,
        &format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"]) }}"#,
            ids[0], ids[1]
        ),
    )
    .await;
    assert_eq!(
        values(&schema, &ids[0]).await,
        json!([["a", "b"], "Kim", "CRITICAL", "rack 3"])
    );
}

#[tokio::test]
async fn a_merge_of_differing_values_needs_a_choice_of_exactly_those() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 40);
    let mut devices = ids.chunks(2);
    let theirs =
        json!({ "tags": ["a"], "owner": "Lee", "criticality": "NORMAL", "memo": "rack 4" });
    let index = |field: &str| match field {
        "owner" => 1,
        "criticality" => 2,
        _ => 3,
    };
    for given in BOTH {
        for (fields, message) in [
            (vec!["owner"], "owner"),
            (vec!["criticality"], "criticality"),
            (vec!["memo"], "memo"),
            (
                vec!["owner", "criticality", "memo"],
                "owner, criticality, memo",
            ),
        ] {
            for chosen in [
                json!({ "owner": "Park", "criticality": "LOW", "memo": "rack 5" }),
                json!({ "owner": null, "criticality": null, "memo": null }),
            ] {
                let [survivor, other] = devices.next().unwrap() else {
                    panic!("a chunk is two devices");
                };
                give(&schema, survivor, &full()).await;
                let mut input = full();
                let mut context = json!({});
                let mut expected = json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]);
                for &field in &fields {
                    input[field] = theirs[field].clone();
                    context[field] = chosen[field].clone();
                    expected[index(field)] = if field == "memo" && chosen[field].is_null() {
                        json!("")
                    } else {
                        chosen[field].clone()
                    };
                }
                give(&schema, other, &input).await;
                let before = (read(&schema, survivor).await, read(&schema, other).await);

                for refused in [Value::Null, json!({}), json!({ "tags": ["x"] })] {
                    let res = merge(&schema, given, survivor, &[other], &refused).await;
                    assert_refusal(
                        &refusal(res),
                        &format!(
                            "the devices to merge differ in {message}; choose the value to keep"
                        ),
                        &json!({ "code": "CONTEXT_CHOICE_REQUIRED", "fields": fields }),
                        &["Kim", "Lee", "rack"],
                    );
                }
                assert_eq!(
                    (read(&schema, survivor).await, read(&schema, other).await),
                    before
                );

                ok(merge(&schema, given, survivor, &[other], &context).await);
                assert_eq!(values(&schema, survivor).await, expected, "{context}");
            }
        }
    }

    // An empty owner or memo is none as well, and a choice is used although
    // the devices agree.
    for (context, expected) in [
        (
            json!({ "owner": "", "memo": "" }),
            json!([["a", "b"], null, "CRITICAL", ""]),
        ),
        (
            json!({ "owner": "Park", "criticality": null, "memo": "rack 5" }),
            json!([["a", "b"], "Park", null, "rack 5"]),
        ),
    ] {
        let [survivor, other] = devices.next().unwrap() else {
            panic!("a chunk is two devices");
        };
        give(&schema, survivor, &full()).await;
        give(&schema, other, &full()).await;
        ok(merge(&schema, Given::Variable, survivor, &[other], &context).await);
        assert_eq!(values(&schema, survivor).await, expected, "{context}");
    }
}

#[tokio::test]
async fn a_merge_unites_up_to_20_tags_and_takes_a_given_set_as_the_whole() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 12);
    let mut devices = ids.chunks(2);
    let all = tags(21, 4);

    // A union of exactly 20 tags, one of them on both devices.
    let [survivor, other] = devices.next().unwrap() else {
        panic!("a chunk is two devices");
    };
    give(&schema, survivor, &json!({ "tags": all[..11] })).await;
    give(&schema, other, &json!({ "tags": all[10..20] })).await;
    ok(merge(&schema, Given::Variable, survivor, &[other], &json!({})).await);
    assert_eq!(values(&schema, survivor).await[0], json!(all[..20]));

    for given in BOTH {
        for (chosen, expected) in [(json!([]), json!([])), (json!(all[1..]), json!(all[1..]))] {
            let [survivor, other] = devices.next().unwrap() else {
                panic!("a chunk is two devices");
            };
            give(&schema, survivor, &json!({ "tags": all[..11] })).await;
            give(&schema, other, &json!({ "tags": all[11..] })).await;
            let before = (read(&schema, survivor).await, read(&schema, other).await);
            for context in [Value::Null, json!({}), json!({ "tags": null })] {
                let res = merge(&schema, given, survivor, &[other], &context).await;
                assert_refusal(
                    &refusal(res),
                    "a device has at most 20 tags, not 21",
                    &json!({ "code": "TAG_LIMIT_EXCEEDED" }),
                    &["가"],
                );
            }
            assert_eq!(
                (read(&schema, survivor).await, read(&schema, other).await),
                before
            );
            let context = json!({ "tags": chosen });
            ok(merge(&schema, given, survivor, &[other], &context).await);
            assert_eq!(values(&schema, survivor).await[0], expected);
        }
    }
}

#[tokio::test]
async fn the_changes_of_a_survivor_are_its_own_in_version_order() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    give(&schema, &ids[0], &json!({ "memo": "mine" })).await;
    give(&schema, &ids[1], &json!({ "owner": "Kim" })).await;
    give(&schema, &ids[1], &json!({ "owner": "Lee" })).await;
    let changes = async |device: &str| {
        let value = data(
            &schema,
            &format!(
                r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{device}") {{
                    version changes {{ version kind relatedDeviceId fields {{ path after }} }}
                }} }}"#
            ),
        )
        .await;
        value["daiDevice"].clone()
    };
    let before = changes(&ids[0]).await["changes"].clone();
    let before = before.as_array().unwrap();

    ok(merge(&schema, Given::Variable, &ids[0], &[&ids[1]], &Value::Null).await);
    let after = changes(&ids[0]).await;
    let entries = after["changes"].as_array().unwrap();
    assert_eq!(entries.len(), before.len() + 1);
    assert_eq!(entries[..before.len()], before[..]);
    let versions: Vec<Value> = entries
        .iter()
        .map(|entry| entry["version"].clone())
        .collect();
    let expected: Vec<Value> = (1..=entries.len()).map(|n| json!(n.to_string())).collect();
    assert_eq!(versions, expected);
    assert_eq!(after["version"], versions[versions.len() - 1]);
    let merged = entries.last().unwrap();
    assert_eq!(merged["kind"], json!("MERGED"));
    assert_eq!(merged["relatedDeviceId"], json!(ids[0]));
    let owner = json!({ "path": "owner", "after": r#""Lee""# });
    assert!(merged["fields"].as_array().unwrap().contains(&owner));
    // An old id reads the current device's.
    assert_eq!(changes(&ids[1]).await, after);
}

#[tokio::test]
async fn an_import_keeps_absent_values_and_clears_empty_ones() {
    let schema = TestSchema::new().await;
    let row = |columns: &Value| {
        let mut row = json!({ "assetId": "A-1", "macs": [], "fixedIps": [] });
        for (name, value) in columns.as_object().unwrap() {
            row[name] = value.clone();
        }
        json!([row])
    };
    let filled =
        json!({ "tags": "b;a", "owner": "Kim", "criticality": "critical", "note": "rack 3" });
    let stored = json!([["a", "b"], "Kim", "CRITICAL", "rack 3"]);
    let created = import(&schema, Given::Variable, &row(&filled)).await;
    assert_eq!(created[0]["outcome"], json!("CREATED"));
    let device = created[0]["deviceId"].as_str().unwrap();
    assert_eq!(values(&schema, device).await, stored);

    for given in BOTH {
        for (columns, position, expected) in [
            (json!({}), 0, json!(["a", "b"])),
            (
                json!({ "tags": null, "owner": null, "criticality": null, "note": null }),
                0,
                json!(["a", "b"]),
            ),
            (json!({ "tags": "" }), 0, json!([])),
            (json!({ "tags": " ; ;; " }), 0, json!([])),
            (json!({ "tags": "; c ;;C; B;" }), 0, json!(["B", "c"])),
            (json!({ "owner": "" }), 1, Value::Null),
            (json!({ "owner": "  " }), 1, Value::Null),
            (json!({ "owner": " Lee;Park " }), 1, json!("Lee;Park")),
            (json!({ "criticality": "" }), 2, Value::Null),
            (json!({ "criticality": " \t" }), 2, Value::Null),
            (json!({ "criticality": "normal" }), 2, json!("NORMAL")),
            (json!({ "criticality": " LoW\n" }), 2, json!("LOW")),
            (json!({ "note": "" }), 3, json!("")),
            (json!({ "note": "rack 4" }), 3, json!("rack 4")),
        ] {
            import(&schema, given, &row(&filled)).await;
            let before = read(&schema, device).await["version"].clone();
            let results = import(&schema, given, &row(&columns)).await;
            assert_eq!(
                results,
                [json!({ "outcome": "UPDATED", "deviceId": device, "error": null })]
            );
            let mut all = stored.clone();
            all[position] = expected;
            assert_eq!(values(&schema, device).await, all, "{given:?} {columns}");
            assert_eq!(
                read(&schema, device).await["version"] == before,
                all == stored,
                "{columns}"
            );
        }
    }
}

#[tokio::test]
async fn a_row_over_a_limit_or_of_an_unknown_criticality_is_refused_between_two_good_ones() {
    let schema = TestSchema::new().await;
    let row = |asset: &str, name: &str, value: &str| {
        let mut row = json!({ "assetId": asset, "macs": [], "fixedIps": [] });
        row[name] = json!(value);
        row
    };
    let owner = |length: usize| "이".repeat(length);
    let created = import(
        &schema,
        Given::Variable,
        &json!([
            row("LIMIT-1", "tags", &tags(20, 64).join(";")),
            row("LIMIT-2", "owner", &owner(128)),
            row("HELD", "owner", "Kim"),
        ]),
    )
    .await;
    for result in &created {
        assert_eq!(result["outcome"], json!("CREATED"), "{result}");
    }
    let held = created[2]["deviceId"].as_str().unwrap();
    let before = read(&schema, held).await;

    for (n, (name, value, reason, message)) in [
        (
            "tags",
            tags(21, 3).join(";"),
            "TAG_LIMIT_EXCEEDED",
            "a device has at most 20 tags, not 21",
        ),
        (
            "tags",
            tags(1, 65).join(";"),
            "TAG_TOO_LONG",
            "a tag has at most 64 characters, not 65",
        ),
        (
            "owner",
            owner(129),
            "OWNER_TOO_LONG",
            "an owner has at most 128 characters, not 129",
        ),
        (
            "criticality",
            "ask Kim".to_string(),
            "INVALID_CRITICALITY",
            "the criticality is not critical, normal or low",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for given in BOTH {
            let (first, last) = (format!("{given:?}-{n}-1"), format!("{given:?}-{n}-2"));
            let results = import(
                &schema,
                given,
                &json!([
                    row(&first, "tags", "ok"),
                    row("HELD", name, &value),
                    row(&last, "tags", "ok"),
                    // The refused row still has the asset id.
                    row("HELD", "owner", "Lee"),
                ]),
            )
            .await;
            assert_eq!(
                results[1],
                json!({
                    "outcome": "ERROR",
                    "deviceId": null,
                    "error": { "reason": reason, "message": message, "deviceIds": [] },
                })
            );
            for result in [&results[0], &results[2]] {
                assert_eq!(result["outcome"], json!("CREATED"));
                let device = result["deviceId"].as_str().unwrap();
                assert_eq!(values(&schema, device).await[0], json!(["ok"]));
            }
            assert_eq!(results[3]["error"]["reason"], json!("DUPLICATE_ASSET_ID"));
            assert_eq!(read(&schema, held).await, before);
        }
    }
}

/// Returns the operations that take the operator context, `INPUT` being the
/// input object, with the type and the name of the criticality in it.
fn context_operations(ids: &[String]) -> [(&'static str, String, &'static str, &'static str); 4] {
    [
        (
            "mutation",
            format!(
                r#"setDaiDeviceContext(customerId: "{CUSTOMER}", deviceId: "{}", version: "1", input: INPUT)"#,
                ids[0]
            ),
            "DaiDeviceContextInput!",
            "criticality",
        ),
        (
            "mutation",
            format!(
                r#"updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{}"], input: INPUT)"#,
                ids[0]
            ),
            "DaiDeviceContextsInput!",
            "criticality",
        ),
        (
            "mutation",
            format!(
                r#"mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{}", others: ["{}"], context: INPUT)"#,
                ids[0], ids[1]
            ),
            "DaiMergeContextInput",
            "criticality",
        ),
        (
            "query",
            format!(
                r#"daiDevices(customerId: "{CUSTOMER}", filter: INPUT, first: 10) {{ totalCount }}"#
            ),
            "DaiDeviceFilterInput",
            "criticalities",
        ),
    ]
}

/// Asserts that `request` is refused without a word of `ask Kim`, and
/// returns the message.
async fn refused_unechoed(schema: &TestSchema, request: Request) -> String {
    let query = request.query.clone();
    let request =
        schema.request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None);
    let res = schema.schema.execute(request).await;
    assert_eq!(res.errors.len(), 1, "{query}: {res:?}");
    let error = refusal(res);
    let text = serde_json::to_string(&error).unwrap();
    assert!(!text.contains("Kim"), "{query}: {text}");
    error.message
}

#[tokio::test]
async fn an_unknown_criticality_is_refused_without_repeating_it() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    let before = [read(&schema, &ids[0]).await, read(&schema, &ids[1]).await];
    let variables = |value: Value| Variables::from_json(value);

    for (kind, field, input_type, name) in context_operations(&ids) {
        let with = |input: &str| field.replace("INPUT", input);
        let value_type = match name {
            "criticality" => "DaiCriticality",
            _ => "[DaiCriticality!]",
        };
        let requests = [
            // A literal, as a string and as an enum value.
            Request::new(format!(
                r"{kind} {{ {} }}",
                with(&format!(r#"{{ {name}: "ask Kim" }}"#))
            )),
            Request::new(format!(
                "{kind} {{ {} }}",
                with(&format!("{{ {name}: ASK_Kim }}"))
            )),
            // A variable: the input object and the value alone.
            Request::new(format!(
                "{kind}($input: {input_type}) {{ {} }}",
                with("$input")
            ))
            .variables(variables(json!({ "input": { name: "ask Kim" } }))),
            Request::new(format!(
                "{kind}($value: {value_type}) {{ {} }}",
                with(&format!("{{ {name}: $value }}"))
            ))
            .variables(variables(json!({ "value": "ask \"Kim\"" }))),
        ];
        for request in requests {
            let message = refused_unechoed(&schema, request).await;
            assert!(
                message.starts_with("Invalid value for argument ")
                    && message.contains(name)
                    && message.ends_with(r#", expected type "DaiCriticality""#),
                "{message}"
            );
        }

        // The library checks the default of a variable on its own, and
        // reports both the default and the argument that uses it.
        let request = Request::new(format!(
            r#"{kind}($value: {value_type} = "ask Kim") {{ {} }}"#,
            with(&format!("{{ {name}: $value }}"))
        ));
        let request =
            schema.request_with_context(request, RoleGuard::Role(Role::SystemAdministrator), None);
        let errors = schema.schema.execute(request).await.errors;
        assert_ne!(errors.len(), 0);
        let text = serde_json::to_string(&errors).unwrap();
        assert!(!text.contains("Kim"), "{text}");
    }
    assert_eq!(read(&schema, &ids[0]).await, before[0]);
    assert_eq!(read(&schema, &ids[1]).await, before[1]);
}

/// A variable that is declared but not sent makes the library skip the
/// validation of the argument that uses it, so the resolver's parsing of the
/// argument is what refuses the value.
#[tokio::test]
async fn a_value_the_validation_skips_is_refused_without_repeating_it() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 2);
    let before = [read(&schema, &ids[0]).await, read(&schema, &ids[1]).await];

    for (kind, field, input_type, name) in context_operations(&ids) {
        let tags = match input_type {
            "DaiDeviceContextsInput!" => "addTags",
            _ => "tags",
        };
        for input in [
            format!(r#"{{ owner: $unsent, {name}: "ask Kim" }}"#),
            format!("{{ owner: $unsent, {name}: ASK_Kim }}"),
            format!(r#"{{ owner: $unsent, {tags}: [{{ name: "Kim" }}] }}"#),
            format!("{{ {tags}: [$unsent], owner: Kim }}"),
        ] {
            let request = Request::new(format!(
                "{kind}($unsent: String) {{ {} }}",
                field.replace("INPUT", &input)
            ));
            let message = refused_unechoed(&schema, request).await;
            assert!(message.starts_with("Failed to parse "), "{message}");
        }
    }
    for column in ["tags", "owner", "criticality", "note"] {
        let request = Request::new(format!(
            r#"mutation($unsent: String) {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [
                {{ assetId: "A-1", name: $unsent, macs: [], fixedIps: [], {column}: Kim }}
            ]) {{ outcome }} }}"#
        ));
        let message = refused_unechoed(&schema, request).await;
        assert!(message.starts_with("Failed to parse "), "{message}");
    }
    assert_eq!(read(&schema, &ids[0]).await, before[0]);
    assert_eq!(read(&schema, &ids[1]).await, before[1]);
}

/// Returns an import of the device `A-1`, with the fields `columns`, fixing
/// an IP without a site to it.
fn import_fixing_an_ip(columns: &str) -> String {
    format!(
        r#"mutation {{ importDaiDevices(customerId: "{CUSTOMER}", rows: [{{
            assetId: "A-1", macs: ["{}"], fixedIps: [{{ ip: "10.0.0.90" }}] {columns}
        }}]) {{ outcome deviceId error {{ reason message deviceIds }} }} }}"#,
        mac_text(1)
    )
}

/// Imports the device `A-1` for a customer whose default site is not stored,
/// and returns its id.
async fn device_without_a_site(schema: &TestSchema) -> String {
    sensor(&schema.store(), "a.example.com", CUSTOMER);
    let created = import(
        schema,
        Given::Variable,
        &json!([{ "assetId": "A-1", "macs": [mac_text(1), mac_text(2)], "fixedIps": [],
            "tags": "a", "owner": "Kim", "criticality": "low", "note": "rack 3" }]),
    )
    .await;
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), Vec::new());
    created[0]["deviceId"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_import_in_two_steps_writes_the_context_of_its_row() {
    let schema = TestSchema::new().await;
    let device = device_without_a_site(&schema).await;

    // A refused row stores neither its values nor the default site.
    let before = read(&schema, &device).await;
    for (columns, reason) in [
        (
            r#", criticality: "high""#.to_string(),
            "INVALID_CRITICALITY",
        ),
        (
            format!(r#", tags: "{}""#, tags(21, 3).join(";")),
            "TAG_LIMIT_EXCEEDED",
        ),
    ] {
        let value = data(&schema, &import_fixing_an_ip(&columns)).await;
        assert_eq!(
            value["importDaiDevices"][0]["error"]["reason"],
            json!(reason)
        );
        assert_eq!(read(&schema, &device).await, before);
        assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap(), Vec::new());
    }

    let value = data(
        &schema,
        &import_fixing_an_ip(r#", tags: "b;c", owner: "", note: null"#),
    )
    .await;
    assert_eq!(
        value["importDaiDevices"],
        json!([{ "outcome": "UPDATED", "deviceId": device, "error": null }])
    );
    assert_eq!(
        values(&schema, &device).await,
        json!([["b", "c"], null, "LOW", "rack 3"])
    );
    assert_eq!(schema.store().dai_sites(CUSTOMER).unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_sent_between_the_steps_of_an_import_takes_effect_after_it() {
    // The one-device edit has the version from before the import, so it is
    // refused with the version after its last step.
    let schema = TestSchema::new().await;
    let device = device_without_a_site(&schema).await;
    let version = read(&schema, &device).await["version"].clone();
    let edit = format!(
        r#"mutation {{ setDaiDeviceContext(customerId: "{CUSTOMER}", deviceId: "{device}", version: {version}, input: {{ owner: "Park" }}) }}"#
    );
    let columns = r#", tags: "b", owner: "Lee""#;
    let (imported, edited) = during_import(&schema, &import_fixing_an_ip(columns), &edit).await;
    assert_eq!(imported["importDaiDevices"][0]["outcome"], json!("UPDATED"));
    let error = refusal(edited);
    assert_eq!(code(&error).as_deref(), Some("STALE_VERSION"));
    let stored = read(&schema, &device).await;
    assert_eq!(extension(&error, "storedVersion"), stored["version"]);
    assert_eq!(stored["owner"], json!("Lee"));

    // The bulk edit comes after the last step, which would undo it.
    let schema = TestSchema::new().await;
    let device = device_without_a_site(&schema).await;
    let edit = format!(
        r#"mutation {{ updateDaiDeviceContexts(customerId: "{CUSTOMER}", deviceIds: ["{device}"], input: {{ addTags: ["d"], owner: "Park" }}) }}"#
    );
    let (imported, edited) = during_import(&schema, &import_fixing_an_ip(columns), &edit).await;
    assert_eq!(imported["importDaiDevices"][0]["outcome"], json!("UPDATED"));
    ok(edited);
    assert_eq!(
        values(&schema, &device).await,
        json!([["b", "d"], "Park", "LOW", "rack 3"])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_sent_between_the_steps_of_an_import_takes_effect_after_it() {
    let schema = TestSchema::new().await;
    let device = device_without_a_site(&schema).await;
    // A device without an asset id, which can absorb the imported one.
    let value = data(
        &schema,
        &format!(
            r#"mutation {{ splitDaiDevice(customerId: "{CUSTOMER}", deviceId: "{device}", identifiers: [{{ kind: MAC, value: "{}" }}]) }}"#,
            mac_text(2)
        ),
    )
    .await;
    let survivor = value["splitDaiDevice"].as_str().unwrap().to_string();
    // A split leaves the four values on the original device.
    assert_eq!(
        values(&schema, &survivor).await,
        json!([[], null, null, ""])
    );
    assert_eq!(
        values(&schema, &device).await,
        json!([["a"], "Kim", "LOW", "rack 3"])
    );

    let merge = format!(
        r#"mutation {{ mergeDaiDevices(customerId: "{CUSTOMER}", survivor: "{survivor}", others: ["{device}"], context: {{ owner: "Park" }}) }}"#
    );
    let columns = r#", tags: "b", owner: "Lee""#;
    let (imported, merged) = during_import(&schema, &import_fixing_an_ip(columns), &merge).await;
    // The import wrote the device before it was absorbed, and did not undo
    // the choice of the merge.
    assert_eq!(
        imported["importDaiDevices"],
        json!([{ "outcome": "UPDATED", "deviceId": device, "error": null }])
    );
    assert_eq!(ok(merged), json!({ "mergeDaiDevices": survivor }));
    assert_eq!(
        values(&schema, &survivor).await,
        json!([["b"], "Park", "LOW", "rack 3"])
    );
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevice(customerId: "{CUSTOMER}", deviceId: "{survivor}") {{ fixedIps {{ ip }} }} }}"#
        ),
    )
    .await;
    assert_eq!(
        value["daiDevice"]["fixedIps"],
        json!([{ "ip": "10.0.0.90" }])
    );
}

/// Returns the positions in `ids` of the devices `filter` lists, sorted,
/// asserting that its `totalCount` is their number.
async fn matching(schema: &TestSchema, given: Given, filter: &Value, ids: &[String]) -> Vec<usize> {
    let field = format!(
        r#"daiDevices(customerId: "{CUSTOMER}", filter: INPUT, first: 100) {{ totalCount nodes {{ deviceId }} }}"#
    );
    let res = run(
        schema,
        given,
        ("query", &field),
        ("DaiDeviceFilterInput", filter),
    )
    .await;
    let value = ok(res);
    let nodes = value["daiDevices"]["nodes"].as_array().unwrap();
    assert_eq!(
        value["daiDevices"]["totalCount"],
        json!(nodes.len().to_string())
    );
    let mut positions: Vec<usize> = nodes
        .iter()
        .map(|node| ids.iter().position(|id| node["deviceId"] == **id).unwrap())
        .collect();
    positions.sort_unstable();
    positions
}

#[tokio::test]
async fn the_device_list_applies_each_context_filter_alone_and_with_others() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 5);
    for (id, input) in ids.iter().zip([
        json!({ "tags": ["Server", "Lab"], "owner": "Kim Minji", "criticality": "CRITICAL" }),
        json!({ "tags": ["server"], "owner": "Lee", "criticality": "NORMAL" }),
        json!({ "tags": ["lab"], "criticality": "LOW" }),
        json!({ "owner": "minjun Park" }),
        json!({}),
    ]) {
        give(&schema, id, &input).await;
    }
    data(
        &schema,
        &format!(
            r#"mutation {{ setDaiDeviceStates(customerId: "{CUSTOMER}", deviceIds: ["{}", "{}"], verdict: CONFIRMED) }}"#,
            ids[0], ids[4]
        ),
    )
    .await;

    for given in BOTH {
        for (filter, expected) in [
            (json!({}), vec![0, 1, 2, 3, 4]),
            (
                json!({ "tags": null, "criticalities": null, "owner": null, "withoutOwner": null }),
                vec![0, 1, 2, 3, 4],
            ),
            (json!({ "tags": ["SERVER"] }), vec![0, 1]),
            (json!({ "tags": ["server", " LAB "] }), vec![0, 1, 2]),
            (json!({ "tags": ["serv"] }), vec![]),
            (json!({ "tags": [] }), vec![]),
            (json!({ "criticalities": ["CRITICAL"] }), vec![0]),
            // Normal also matches the devices without a criticality.
            (json!({ "criticalities": ["NORMAL"] }), vec![1, 3, 4]),
            (json!({ "criticalities": ["CRITICAL", "LOW"] }), vec![0, 2]),
            (json!({ "criticalities": [] }), vec![]),
            (json!({ "owner": " MINJ " }), vec![0, 3]),
            (json!({ "owner": "" }), vec![0, 1, 2, 3, 4]),
            (json!({ "withoutOwner": true }), vec![2, 4]),
            (json!({ "withoutOwner": false }), vec![0, 1, 3]),
            (
                json!({ "owner": "minj", "withoutOwner": false }),
                vec![0, 3],
            ),
            (json!({ "owner": "minj", "withoutOwner": true }), vec![]),
            (
                json!({ "tags": ["lab"], "criticalities": ["LOW", "CRITICAL"], "withoutOwner": false }),
                vec![0],
            ),
        ] {
            assert_eq!(
                matching(&schema, given, &filter, &ids).await,
                expected,
                "{given:?} {filter}"
            );
        }
    }
    let value = data(
        &schema,
        &format!(
            r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ verdicts: [CONFIRMED], criticalities: [NORMAL] }}) {{ totalCount nodes {{ deviceId }} }} }}"#
        ),
    )
    .await;
    assert_eq!(
        value["daiDevices"],
        json!({ "totalCount": "1", "nodes": [{ "deviceId": ids[4] }] })
    );
}

#[tokio::test]
async fn the_device_list_pages_under_a_context_filter() {
    let schema = TestSchema::new().await;
    let ids = observed(&schema, 7);
    let mut expected = Vec::new();
    for (n, id) in ids.iter().enumerate() {
        if n != 3 && n != 5 {
            give(&schema, id, &json!({ "tags": ["lab"] })).await;
            expected.push(json!(id));
        }
    }
    expected.sort_unstable_by_key(Value::to_string);

    let mut listed = Vec::new();
    let mut after = String::new();
    loop {
        let value = data(
            &schema,
            &format!(
                r#"{{ daiDevices(customerId: "{CUSTOMER}", filter: {{ tags: ["LAB"] }}, first: 2{after}) {{
                    totalCount pageInfo {{ hasNextPage endCursor }} nodes {{ deviceId }}
                }} }}"#
            ),
        )
        .await;
        let page = &value["daiDevices"];
        assert_eq!(page["totalCount"], json!("5"));
        let nodes = page["nodes"].as_array().unwrap();
        listed.extend(nodes.iter().map(|node| node["deviceId"].clone()));
        if page["pageInfo"]["hasNextPage"] == json!(false) {
            break;
        }
        assert_eq!(nodes.len(), 2);
        after = format!(", after: {}", page["pageInfo"]["endCursor"]);
    }
    assert_eq!(listed, expected);
}

fn device_tags(customer: u32) -> String {
    format!(r#"{{ daiDeviceTags(customerId: "{customer}") {{ tag deviceCount }} }}"#)
}

#[tokio::test]
async fn the_tags_of_a_customer_are_listed_once_ignoring_case_with_their_devices() {
    let schema = TestSchema::new().await;
    let none = json!({ "daiDeviceTags": [] });
    assert_eq!(data(&schema, &device_tags(CUSTOMER)).await, none);

    let row = |asset: &str, tags: &str| json!({ "assetId": asset, "macs": [], "fixedIps": [], "tags": tags });
    let rows = json!([
        row("A-1", "server;Lab"),
        row("A-2", "Server"),
        row("A-3", "server;apple"),
        row("A-4", ""),
    ]);
    import(&schema, Given::Variable, &rows).await;
    data(
        &schema,
        &format!(
            r#"mutation {{ importDaiDevices(customerId: "{OTHER}", rows: [{{ assetId: "B-1", macs: [], fixedIps: [], tags: "server;theirs" }}]) {{ outcome }} }}"#
        ),
    )
    .await;

    assert_eq!(
        data(&schema, &device_tags(CUSTOMER)).await,
        json!({ "daiDeviceTags": [
            { "tag": "apple", "deviceCount": 1 },
            { "tag": "Lab", "deviceCount": 1 },
            { "tag": "server", "deviceCount": 3 },
        ] })
    );
    assert_eq!(
        data(&schema, &device_tags(OTHER)).await,
        json!({ "daiDeviceTags": [
            { "tag": "server", "deviceCount": 1 },
            { "tag": "theirs", "deviceCount": 1 },
        ] })
    );
    // A tag no device has any more is gone.
    import(
        &schema,
        Given::Variable,
        &json!([row("A-1", ""), row("A-3", "")]),
    )
    .await;
    assert_eq!(
        data(&schema, &device_tags(CUSTOMER)).await,
        json!({ "daiDeviceTags": [{ "tag": "Server", "deviceCount": 1 }] })
    );
}
