use review_database::{AlertPause, NodeProfile};

use super::*;
use crate::graphql::TestSchema;

const HOST: &str = "a.example.com";
const CHANGED: i64 = 1_000;

fn pause(start: i64) -> AlertPause {
    AlertPause {
        start,
        end: start + 5_000,
        reason: "reason".to_string(),
    }
}

/// Ends the earlier pause while somebody else sets a pause that starts at
/// `other`, right after the first one was read.
async fn end_while_another_is_set(other: i64) -> (bool, AlertPauseState, usize) {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let pauses = store.alert_pauses_map();
    let first = AlertSetting {
        value: (),
        revision: review_database::AlertSettingRevision::default(),
    };
    pauses.set(HOST, &pause(900), first.revision).unwrap();
    let mut reads = 0;
    let ended = end_earlier_pause(&pauses, HOST, CHANGED, || {
        let stored = pauses.get(HOST, CHANGED)?;
        reads += 1;
        if reads == 1 {
            pauses.set(HOST, &pause(other), stored.revision)?;
        }
        Ok(stored)
    })
    .unwrap();
    let left = pauses.get(HOST, other + 1).unwrap().value.unwrap();
    (ended, left, reads)
}

#[tokio::test]
async fn a_pause_that_was_changed_in_between_is_looked_at_again() {
    let (ended, left, reads) = end_while_another_is_set(950).await;
    assert!(ended);
    assert_eq!(left.pause.end, CHANGED);
    assert_eq!(reads, 2);
}

#[tokio::test]
async fn a_pause_that_started_after_the_change_stays() {
    for start in [CHANGED, CHANGED + 1] {
        let (ended, left, reads) = end_while_another_is_set(start).await;
        assert!(!ended);
        assert!(left.active);
        assert_eq!(left.pause, pause(start));
        assert_eq!(reads, 2);
    }
}

#[tokio::test]
async fn a_host_that_another_node_has_by_then_is_left_alone() {
    let schema = TestSchema::new().await;
    let store = schema.store();
    let hosts = store.monitored_hosts_map();
    hosts.record_component(HOST, "hog", 1).unwrap();
    let node = Node {
        host_address: None,
        id: u32::MAX,
        name: "another".to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id: 1,
            description: String::new(),
            hostname: HOST.to_string(),
        }),
        profile_draft: None,
        agents: vec![],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    };
    let id = store.node_map().put(&node).unwrap();
    assert!(!remove_unless_claimed(&store, HOST).unwrap());
    assert_eq!(hosts.components(Some(HOST)).unwrap().len(), 1);

    store.node_map().remove(id).unwrap();
    assert!(remove_unless_claimed(&store, HOST).unwrap());
    assert_eq!(hosts.components(Some(HOST)).unwrap(), []);
}
