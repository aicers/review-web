use review_database::{ChannelFields, ChannelMember, ChannelSegment};

use super::*;

const QUERY: &str = r#"{ watchedChannels(customerId: "1") { revision channels {
    id name canBeJudged obstacles { reason member { sensor inputPort channelVlan } } } } }"#;

pub(super) fn change(customer: &str, channel: &str, watched: bool, revision: &str) -> String {
    format!(
        "mutation {{ setChannelWatched(customerId: \"{customer}\", channelId: \"{channel}\", \
         watched: {watched}, revision: \"{revision}\") }}"
    )
}

fn add(schema: &TestSchema, customer_id: u32, name: &str, members: Vec<ChannelMember>) -> String {
    let fields = ChannelFields {
        name: name.to_string(),
        segment: ChannelSegment::Unspecified,
        members,
        store_all: None,
    };
    let id = schema.store().channels_map().add(customer_id, &fields);
    id.unwrap().to_string()
}

async fn watched(schema: &TestSchema) -> (Vec<String>, String) {
    let answer = admin(schema, QUERY).await;
    let answer = &answer["watchedChannels"];
    let ids = answer["channels"].as_array().unwrap().iter();
    (
        ids.map(|channel| channel["id"].as_str().unwrap().to_string())
            .collect(),
        answer["revision"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn a_channel_is_watched_from_when_it_is_turned_on_until_it_is_off_or_removed() {
    let schema = three_hosts().await;
    let one = add(&schema, 1, "one", vec![]);
    let two = add(&schema, 1, "two", vec![]);
    let other = add(&schema, 2, "other", vec![]);
    assert_eq!(watched(&schema).await, (vec![], FIRST.to_string()));

    let turn = async |channel: &str, on: bool| {
        let (_, revision) = watched(&schema).await;
        let new = admin(&schema, &change("1", channel, on, &revision)).await;
        let (ids, revision) = watched(&schema).await;
        assert_eq!(new["setChannelWatched"], revision);
        ids
    };
    assert_eq!(turn(&two, true).await, std::slice::from_ref(&two));
    assert_eq!(turn(&one, true).await, [one.clone(), two.clone()]);
    assert_eq!(turn(&one, true).await, [one.clone(), two.clone()]);
    assert_eq!(turn(&one, false).await, std::slice::from_ref(&two));

    let (_, revision) = watched(&schema).await;
    for (customer, channel) in [
        ("1", other.as_str()),
        ("1", "99"),
        ("1", "x"),
        ("9", &two),
        ("x", &two),
    ] {
        let revision = if customer == "1" { &revision } else { FIRST };
        assert_refused(
            &schema,
            &change(customer, channel, true, revision),
            "CHANNEL_NOT_FOUND",
        )
        .await;
    }
    for old in [FIRST, "no revision"] {
        assert_stale(&schema, &change("1", &one, true, old), &revision).await;
    }
    assert_eq!(
        watched(&schema).await,
        (vec![two.clone()], revision.clone())
    );

    // Removing the channel ends the watching and gives a new revision.
    schema
        .store()
        .channels_map()
        .remove(1, two.parse().unwrap())
        .unwrap();
    let (ids, removed) = watched(&schema).await;
    assert_eq!(ids, Vec::<String>::new());
    assert_stale(&schema, &change("1", &two, false, &revision), &removed).await;
    let query = change("1", &two, true, &removed);
    assert_refused(&schema, &query, "CHANNEL_NOT_FOUND").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_changes_at_once_one_succeeds() {
    let schema = three_hosts().await;
    let one = add(&schema, 1, "one", vec![]);
    let query = change("1", &one, true, FIRST);
    assert_one_succeeds(&schema, &query).await;
}

#[tokio::test]
async fn a_watched_channel_says_what_keeps_it_from_being_judged() {
    let schema = three_hosts().await;
    let empty = add(&schema, 1, "empty", vec![]);
    let silent = add(
        &schema,
        1,
        "silent",
        vec![ChannelMember {
            sensor: "piglet.a.example.com".to_string(),
            input_port: "p0".to_string(),
            channel_vlan: Some(3),
        }],
    );
    let mut revision = FIRST.to_string();
    for channel in [&empty, &silent] {
        let answer = admin(&schema, &change("1", channel, true, &revision)).await;
        revision = answer["setChannelWatched"].as_str().unwrap().to_string();
    }
    let expected = json!({"watchedChannels": {"revision": revision, "channels": [
        {
            "id": empty, "name": "empty", "canBeJudged": false,
            "obstacles": [{"reason": "NO_MEMBERS", "member": null}]
        },
        {
            "id": silent, "name": "silent", "canBeJudged": false,
            "obstacles": [{"reason": "NO_VALUES", "member": {
                "sensor": "piglet.a.example.com", "inputPort": "p0", "channelVlan": 3
            }}]
        }
    ]}});
    assert_eq!(admin(&schema, QUERY).await, expected);
    assert_eq!(scoped(&schema, QUERY, Some(&[1])).await, expected);
    // A customer out of scope is refused as `channels` refuses it.
    let channels = r#"{ channels(customerId: "1") { id } }"#;
    let answers = [
        schema.execute_as_scoped_user(QUERY, SCOPED, Some(vec![2])),
        schema.execute_as_scoped_user(channels, SCOPED, Some(vec![2])),
    ];
    for answer in answers {
        assert_eq!(answer.await.errors[0].message, "Forbidden");
    }
}

#[tokio::test]
async fn a_channel_whose_member_is_counted_can_be_judged() {
    let schema = TestSchema::new().await;
    let sensor = review_database::Agent {
        node_id: u32::MAX,
        key: "sensor".to_string(),
        kind: review_database::AgentKind::Sensor,
        status: review_database::AgentStatus::Enabled,
        config: None,
        draft: None,
        installed_version: None,
        installed_commit: None,
        lifecycle: review_database::Lifecycle::NotInstalled,
        bound_addrs: vec![],
        instance: None,
        run_as_root: false,
        run_as_root_draft: None,
        privilege_profile: None,
    };
    {
        let store = schema.store();
        let id = put_node(&store, 1, HOST_A);
        let (mut node, _, _) = store.node_map().get_by_id(id).unwrap().unwrap();
        store.node_map().remove(id).unwrap();
        node.agents.push(sensor);
        node.id = u32::MAX;
        store.node_map().put(&node).unwrap();
        let mut row = crate::graphql::health_api_tests::sensor_minute("Collector", false);
        row.received = pauses::now();
        // The port of the row is "p", with traffic without a VLAN tag.
        store
            .metrics_map()
            .store_sensor_minute(HOST_A, "sensor", pauses::now(), &row)
            .unwrap();
    }
    let member = |channel_vlan| ChannelMember {
        sensor: "piglet.a.example.com".to_string(),
        input_port: "p".to_string(),
        channel_vlan,
    };
    let counted = add(&schema, 1, "counted", vec![member(None)]);
    let apart = add(&schema, 1, "apart", vec![member(Some(5))]);
    let mut revision = FIRST.to_string();
    for channel in [&counted, &apart] {
        let answer = admin(&schema, &change("1", channel, true, &revision)).await;
        revision = answer["setChannelWatched"].as_str().unwrap().to_string();
    }
    let answer = admin(&schema, QUERY).await;
    let channels = &answer["watchedChannels"]["channels"];
    assert_eq!(channels[0]["canBeJudged"], true);
    assert_eq!(channels[0]["obstacles"], json!([]));
    assert_eq!(channels[1]["canBeJudged"], false);
    assert_eq!(channels[1]["obstacles"][0]["reason"], "NOT_COUNTED_APART");
}
