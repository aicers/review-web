use review_database::{AlertPause, MAX_ALERT_PAUSE};

use super::super::pause::{end_early, set};
use super::*;

const HOUR: i64 = 3_600_000_000_000;

pub(super) fn now() -> i64 {
    i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap()
}

pub(super) fn pause(hostname: &str, end: i64, reason: &str, revision: &str) -> String {
    format!(
        "mutation {{ pauseHostHealthAlerts(hostname: \"{hostname}\", end: \"{end}\", \
         reason: {reason:?}, revision: \"{revision}\") }}"
    )
}

pub(super) fn end(hostname: &str, revision: &str) -> String {
    format!(
        "mutation {{ endHostHealthAlertPause(hostname: \"{hostname}\", \
         revision: \"{revision}\") }}"
    )
}

pub(super) fn query(hostnames: &[&str]) -> String {
    format!(
        "{{ hostHealthAlertPauses(hostnames: {hostnames:?}) \
         {{ hostname revision pause {{ start end reason }} }} }}"
    )
}

async fn stored(schema: &TestSchema, hostname: &str) -> Value {
    admin(schema, &query(&[hostname])).await["hostHealthAlertPauses"][0].take()
}

fn code(error: &async_graphql::Error) -> String {
    let extensions = serde_json::to_value(error.extensions.as_ref().unwrap()).unwrap();
    extensions["code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_query_of_pauses_shares_the_store_with_other_readers() {
    let schema = three_hosts().await;
    let request = schema.request_with_guard(
        query(&[HOST_A]).as_str().into(),
        RoleGuard::Role(Role::SystemAdministrator),
    );
    let executor = schema.schema.clone();
    let (answer, answers) = std::sync::mpsc::channel();
    // Another reader keeps the store until the query has answered.
    let reading = schema.store();
    let reader = std::thread::spawn(move || {
        let response = futures::executor::block_on(executor.execute(request));
        answer.send(response).unwrap();
    });
    let response = answers.recv_timeout(std::time::Duration::from_secs(60));
    drop(reading);
    reader.join().unwrap();
    let answer = data(response.expect("the query does not wait for the other reader"));
    assert_eq!(answer["hostHealthAlertPauses"][0]["hostname"], HOST_A);
}

#[tokio::test]
async fn a_pause_starts_now_is_replaced_and_ends_early() {
    let schema = three_hosts().await;
    assert_eq!(
        stored(&schema, HOST_A).await,
        json!({"hostname": HOST_A, "revision": FIRST, "pause": null})
    );
    let mut revision = json!(FIRST);
    for reason in ["update", " replaced "] {
        let before = now();
        let until = before + HOUR;
        let query = pause(HOST_A, until, reason, revision.as_str().unwrap());
        revision = admin(&schema, &query).await["pauseHostHealthAlerts"].take();
        let stored = stored(&schema, HOST_A).await;
        assert_eq!(stored["revision"], revision);
        assert_eq!(stored["pause"]["end"], until.to_string());
        assert_eq!(stored["pause"]["reason"], reason);
        let start: i64 = stored["pause"]["start"].as_str().unwrap().parse().unwrap();
        assert!((before..=now()).contains(&start));
    }
    assert_stale(&schema, &end(HOST_A, FIRST), revision.as_str().unwrap()).await;
    let query = end(HOST_A, revision.as_str().unwrap());
    let ended = admin(&schema, &query).await["endHostHealthAlertPause"].take();
    assert_ne!(ended, revision);
    assert_eq!(
        stored(&schema, HOST_A).await,
        json!({"hostname": HOST_A, "revision": ended, "pause": null})
    );
    // It is over, and the revision is still good for the next one.
    let ended = ended.as_str().unwrap();
    assert_refused(&schema, &end(HOST_A, ended), "HEALTH_ALERTS_NOT_PAUSED").await;
    admin(&schema, &pause(HOST_A, now() + HOUR, "again", ended)).await;
}

#[tokio::test]
async fn a_refused_pause_changes_nothing() {
    let schema = three_hosts().await;
    let later = now() + HOUR;
    for (hostname, until, reason, code) in [
        (UNKNOWN, later, "reason", "HOST_NOT_FOUND"),
        ("", later, "reason", "HOST_NOT_FOUND"),
        (HOST_A, now(), "r", "HEALTH_ALERT_PAUSE_END_NOT_AFTER_START"),
        (
            HOST_A,
            i64::MIN,
            "r",
            "HEALTH_ALERT_PAUSE_END_NOT_AFTER_START",
        ),
        (
            HOST_A,
            later + 24 * HOUR,
            "r",
            "HEALTH_ALERT_PAUSE_TOO_LONG",
        ),
        (HOST_A, i64::MAX, "r", "HEALTH_ALERT_PAUSE_TOO_LONG"),
        (HOST_A, later, "", "HEALTH_ALERT_PAUSE_REASON_EMPTY"),
        (
            HOST_A,
            later,
            " \t\n\u{3000}",
            "HEALTH_ALERT_PAUSE_REASON_EMPTY",
        ),
    ] {
        // The reason goes as a variable, since GraphQL has other escapes.
        let query = "mutation ($h: String!, $e: StringNumber!, $r: String!, $v: String!) \
                     { pauseHostHealthAlerts(hostname: $h, end: $e, reason: $r, revision: $v) }";
        let request = async_graphql::Request::new(query).variables(
            async_graphql::Variables::from_json(json!({
                "h": hostname, "e": until.to_string(), "r": reason, "v": FIRST
            })),
        );
        let request =
            schema.request_with_guard(request, RoleGuard::Role(Role::SystemAdministrator));
        let response = schema.schema.execute(request).await;
        assert_eq!(response.errors.len(), 1, "{reason:?}: {response:?}");
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from(code))
        );
    }
    let revision = |hostname| {
        let hosts = stored(&schema, hostname);
        async move { hosts.await["revision"].take() }
    };
    assert_eq!(revision(HOST_A).await, FIRST);
    for hostname in [HOST_A, UNKNOWN] {
        assert_refused(&schema, &end(hostname, FIRST), "HEALTH_ALERTS_NOT_PAUSED").await;
    }
    for old in ["11111111111111111111111111111111", "no revision"] {
        assert_stale(&schema, &pause(HOST_A, later, "r", old), FIRST).await;
        assert_stale(&schema, &end(HOST_A, old), FIRST).await;
    }
}

#[tokio::test]
async fn a_pause_of_exactly_a_day_is_accepted_and_ends_when_it_has_passed() {
    let schema = three_hosts().await;
    let store = schema.store();
    let start = now();
    let of = |length| AlertPause {
        start,
        end: start + length,
        reason: "reason".to_string(),
    };
    let refused = set(&store, HOST_A, &of(MAX_ALERT_PAUSE + 1), FIRST).unwrap_err();
    assert_eq!(code(&refused), "HEALTH_ALERT_PAUSE_TOO_LONG");
    let refused = set(&store, HOST_A, &of(0), FIRST).unwrap_err();
    assert_eq!(code(&refused), "HEALTH_ALERT_PAUSE_END_NOT_AFTER_START");
    assert_eq!(MAX_ALERT_PAUSE, 24 * HOUR);
    let revision = set(&store, HOST_A, &of(24 * HOUR), FIRST)
        .unwrap()
        .to_string();
    // The end does not belong to the pause.
    let refused = end_early(&store, HOST_A, start + 24 * HOUR, &revision).unwrap_err();
    assert_eq!(code(&refused), "HEALTH_ALERTS_NOT_PAUSED");
    end_early(&store, HOST_A, start + 24 * HOUR - 1, &revision).unwrap();
}

#[tokio::test]
async fn a_pause_that_has_passed_is_not_returned_but_its_revision_is() {
    let schema = three_hosts().await;
    let revision = {
        let store = schema.store();
        let passed = AlertPause {
            start: now() - 2 * HOUR,
            end: now() - HOUR,
            reason: "reason".to_string(),
        };
        set(&store, HOST_A, &passed, FIRST).unwrap().to_string()
    };
    assert_eq!(
        stored(&schema, HOST_A).await,
        json!({"hostname": HOST_A, "revision": revision, "pause": null})
    );
    let query = end(HOST_A, &revision);
    assert_refused(&schema, &query, "HEALTH_ALERTS_NOT_PAUSED").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_changes_at_once_one_succeeds() {
    let schema = three_hosts().await;
    let query = pause(HOST_A, now() + HOUR, "reason", FIRST);
    assert_one_succeeds(&schema, &query).await;
}

#[tokio::test]
async fn a_caller_gets_the_pauses_of_the_hosts_it_may_see() {
    let schema = three_hosts().await;
    for hostname in [HOST_A, HOST_B, LONE] {
        admin(&schema, &pause(hostname, now() + HOUR, hostname, FIRST)).await;
    }
    let query = query(&[LONE, UNKNOWN, HOST_A, HOST_B, HOST_A]);
    let reasons = |answer: &Value| -> Vec<String> {
        answer["hostHealthAlertPauses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|host| host["pause"]["reason"].as_str().unwrap().to_string())
            .collect()
    };
    for (customers, hosts) in [
        (Some(&[][..]), &[][..]),
        (Some(&[1]), &[HOST_A]),
        (Some(&[1, 2]), &[HOST_A, HOST_B]),
        (None, &[HOST_A, HOST_B]),
    ] {
        assert_eq!(reasons(&scoped(&schema, &query, customers).await), hosts);
    }
    assert_eq!(
        reasons(&admin(&schema, &query).await),
        [LONE, HOST_A, HOST_B]
    );
}
