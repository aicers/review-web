//! Who may call each device identification query and mutation: the roles,
//! the customer scope and the deletion guard.

use review_database::{Role, Store};

use super::{CUSTOMER, OTHER, run_as, sensor, wall_clock};
use crate::graphql::TestSchema;
use crate::graphql::customer_deletion_guard::test_support::{
    assert_locked, assert_not_locked, put_running_job,
};

const DEVICE: &str = "6b7d2c4e-9a1f-4c3b-8e5d-0f1a2b3c4d5e";
const OTHER_DEVICE: &str = "1c2d3e4f-5a6b-4c7d-8e9f-a0b1c2d3e4f5";
const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Every DAI query, for `customer`.
#[allow(clippy::too_many_lines)] // One entry for each query and field.
fn queries(customer: u32) -> Vec<String> {
    vec![
        format!(
            r#"{{ daiCustomerSettings(customerIds: ["{customer}"]) {{ multiSite siteInUse revision observationKinds {{ kind enabled enabledAt }} }} }}"#
        ),
        format!(r#"{{ daiSites(customerId: "{customer}") {{ token name }} }}"#),
        format!(r#"{{ daiDeviceTags(customerId: "{customer}") {{ tag deviceCount }} }}"#),
        format!(
            r#"{{ daiDevices(customerId: "{customer}", filter: {{ tags: ["a"], criticalities: [NORMAL], owner: "a", withoutOwner: false }}) {{ nodes {{ tags owner criticality }} }} }}"#
        ),
        format!(
            r#"{{ daiDevicesById(customerId: "{customer}", deviceIds: ["{DEVICE}"]) {{ device {{ tags owner criticality }} }} }}"#
        ),
        format!(
            r#"{{ daiDevice(customerId: "{customer}", deviceId: "{DEVICE}") {{ tags owner criticality }} }}"#
        ),
        format!(r#"{{ daiChecks(customerId: "{customer}") {{ revision checks {{ kind }} }} }}"#),
        format!(
            r#"{{ daiCheckMatches(customerId: "{customer}", check: EOL_OS, first: 1) {{ totalCount nodes {{ device {{ deviceId name currentAddresses {{ site ip }} }} }} }} }}"#
        ),
        format!(
            r#"{{ daiCheckMatches(customerId: "{customer}", check: PRIVILEGED_GROUP_ADDED, first: 1) {{ totalCount nodes {{ account {{ accountId name }} group {{ domainSid sid name }} addedAt changedBy {{ name domain sid }} memberIsGroup }} }} }}"#
        ),
        format!(
            r#"{{ daiCoverage(customerId: "{customer}") {{ alertPercent sites {{ site alertSince days {{ date }} }} }} }}"#
        ),
        format!(
            r#"{{ daiCoverageSubnets(customerId: "{customer}", site: "nosuchst") {{ network counts {{ percent }} }} }}"#
        ),
        format!(
            r#"{{ daiIpv6Networks(customerId: "{customer}", site: "nosuchst") {{ network visibility }} }}"#
        ),
        format!(r#"{{ daiSensorKindReceipts(customerId: "{customer}") {{ sensor kind time }} }}"#),
        format!(
            r#"{{ daiIpOnlyNetworks(customerId: "{customer}", filter: {{ family: IPV6 }}, first: 1) {{ totalCount nodes {{ network }} }} }}"#
        ),
        format!(
            r#"{{ daiDevices(customerId: "{customer}", filter: {{ checks: [EOL_OS] }}) {{ nodes {{ checks }} }} }}"#
        ),
        format!(
            r#"{{ daiDevicesById(customerId: "{customer}", deviceIds: ["{DEVICE}"]) {{ device {{ checks }} }} }}"#
        ),
        format!(r#"{{ daiDevice(customerId: "{customer}", deviceId: "{DEVICE}") {{ checks }} }}"#),
        format!(
            r#"{{ daiDuplicateCandidates(customerId: "{customer}", includeDismissed: true, first: 1) {{ totalCount nodes {{ evidence }} }} }}"#
        ),
        format!(
            r#"{{ daiDevices(customerId: "{customer}") {{ nodes {{ earlierIdentifiers {{ kind value leftAt }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDevicesById(customerId: "{customer}", deviceIds: ["{DEVICE}"]) {{ device {{ earlierIdentifiers {{ kind }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDevice(customerId: "{customer}", deviceId: "{DEVICE}") {{ earlierIdentifiers {{ kind }} identifiers {{ earlierOwners {{ deviceId leftAt }} }} }} }}"#
        ),
        format!(
            r#"{{ daiCustomerSettings(customerIds: ["{customer}"]) {{ historyRetentionDays }} }}"#
        ),
        format!(
            r#"{{ daiResolve(customerId: "{customer}", items: [{{ ip: "10.0.0.1", at: "2026-11-26T00:00:00Z" }}]) {{ ... on DaiResolveAnswer {{ criticality checks }} }} }}"#
        ),
        format!(
            r#"{{ daiResolveHost(customerId: "{customer}", withAccounts: true, requests: [{{ endpointId: "{DEVICE}", at: "2026-11-26T00:00:00Z" }}]) {{ ... on DaiResolveHostAnswer {{ kind accounts {{ name localEndpointId localDevice {{ deviceId }} }} }} }} }}"#
        ),
        format!(
            r#"{{ daiSearch(customerId: "{customer}", text: "printer") {{ matches {{ target {{ ... on DaiSearchDevice {{ deviceName }} }} }} }} }}"#
        ),
        format!(
            r#"{{ daiCustomerSettings(customerIds: ["{customer}"]) {{ coverageAlertPercent }} }}"#
        ),
        format!(
            r#"{{ daiCustomerSettings(customerIds: ["{customer}"]) {{ hostObservationKinds {{ kind enabled enabledAt }} }} }}"#
        ),
        format!(
            r#"{{ daiNetworkSites(customerId: "{customer}") {{ revision rows {{ network server site }} }} }}"#
        ),
        format!(
            r#"{{ daiHostCollection(customerId: "{customer}") {{ extractor {{ agent }} kinds {{ kind }} domainControllers {{ endpointId domainName }} }} }}"#
        ),
        format!(
            r#"{{ daiCoverage(customerId: "{customer}") {{ sites {{ counts {{ endpoint }} }} }} }}"#
        ),
        format!(r#"{{ daiAccounts(customerId: "{customer}") {{ totalCount }} }}"#),
        format!(
            r#"{{ daiAccount(customerId: "{customer}", accountId: "{DEVICE}") {{ accountId }} }}"#
        ),
        format!(
            r#"{{ daiAccountsById(customerId: "{customer}", accountIds: ["{DEVICE}"]) {{ askedId }} }}"#
        ),
        format!(
            r#"{{ daiNetbiosRealms(customerId: "{customer}") {{ revision entries {{ domain realm }} learned {{ users }} }} }}"#
        ),
        format!(
            r#"{{ daiSharedIps(customerId: "{customer}") {{ revision entries {{ site ip memo declaredAt }} }} }}"#
        ),
        format!(r#"{{ daiRelaySites(customerId: "{customer}") {{ revision }} }}"#),
        format!(
            r#"{{ daiResolve(customerId: "{customer}", withAccounts: true, withPastIps: true, items: [{{ ip: "10.0.0.1", at: "2026-11-26T00:00:00Z" }}]) {{ __typename ... on DaiResolveAnswer {{ certainty multiSite accounts {{ accountId }} pastIps {{ ip }} }} }} }}"#
        ),
        format!(r#"{{ daiDevices(customerId: "{customer}") {{ totalCount }} }}"#),
        format!(r#"{{ daiIpOnlyDevices(customerId: "{customer}") {{ totalCount }} }}"#),
        format!(
            r#"{{ daiDevice(customerId: "{customer}", deviceId: "{DEVICE}") {{ deviceId }} }}"#
        ),
        format!(
            r#"{{ daiDevicesById(customerId: "{customer}", deviceIds: ["{DEVICE}"]) {{ askedId device {{ deviceId }} }} }}"#
        ),
        format!(r#"{{ daiSearch(customerId: "{customer}", text: "printer") {{ truncated }} }}"#),
        format!(r#"{{ daiCollectionStatus(customerId: "{customer}") {{ candidateRanges }} }}"#),
        format!(r#"{{ daiRangeCandidates(customerId: "{customer}") {{ range siteUnknown }} }}"#),
        format!(r#"{{ daiIgnoredRanges(customerId: "{customer}") {{ range }} }}"#),
        format!(
            r#"{{ daiUnknownFingerprints(customerId: "{customer}", kind: DHCP, labeled: false, first: 10) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiSharedIpCandidates(customerId: "{customer}", includeDismissed: true) {{ ip }} }}"#
        ),
        format!(
            r#"{{ daiChanges(customerId: "{customer}", order: OLDEST_FIRST, limit: 1) {{ lastSeq nextSeq changes {{ seq groupSid coveredByDetection }} }} }}"#
        ),
        format!(
            r#"{{ daiNames(customerId: "{customer}", deviceIds: ["{DEVICE}"], accountIds: ["{DEVICE}"]) {{ devices {{ name }} accounts {{ name }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceChanges(customerId: "{customer}", deviceId: "{DEVICE}") {{ totalCount }} }}"#
        ),
        format!(r#"{{ daiConflicts(customerId: "{customer}") {{ totalCount }} }}"#),
        format!(
            r#"{{ daiDevices(customerId: "{customer}", filter: {{ openConflict: true }}) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiLogonSessions(customerId: "{customer}", deviceId: "{DEVICE}", from: "2026-11-26T00:00:00Z", to: "2026-11-27T00:00:00Z") {{ totalCount gapCount gaps {{ cause }} }} }}"#
        ),
        format!(
            r#"{{ daiLogonSessions(customerId: "{customer}", accountId: "{DEVICE}", from: "2026-11-26T00:00:00Z", to: "2026-11-27T00:00:00Z") {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiDeviceNetworkLogons(customerId: "{customer}", deviceId: "{DEVICE}") {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiAccountChanges(customerId: "{customer}", accountId: "{DEVICE}") {{ totalCount }} }}"#
        ),
        format!(r#"{{ daiPrivilegedDomains(customerId: "{customer}") {{ domainSid }} }}"#),
        format!(
            r#"{{ daiAccounts(customerId: "{customer}", filter: {{ privileged: true }}) {{ nodes {{ privilege {{ effective groups {{ sid }} }} localEndpointId localDevice {{ deviceId }} }} }} }}"#
        ),
        format!(
            r#"{{ daiAccount(customerId: "{customer}", accountId: "{DEVICE}") {{ privilege {{ operator }} localEndpointId localDevice {{ deviceId }} }} }}"#
        ),
        format!(
            r#"{{ daiAccountsById(customerId: "{customer}", accountIds: ["{DEVICE}"]) {{ account {{ privilege {{ effective }} localDevice {{ name }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDevices(customerId: "{customer}") {{ nodes {{ endpoints {{ endpointId hostName }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDevicesById(customerId: "{customer}", deviceIds: ["{DEVICE}"]) {{ device {{ endpoints {{ endpointId }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDevice(customerId: "{customer}", deviceId: "{DEVICE}") {{ endpoints {{ endpointId }} softwareProducts {{ hostVersions }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceChanges(customerId: "{customer}", deviceId: "{DEVICE}") {{ nodes {{ reason {{ endpointId mac }} }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceByEndpoint(customerId: "{customer}", endpointId: "{DEVICE}") {{ deviceId }} }}"#
        ),
        format!(
            r#"{{ daiDeviceHostInfo(customerId: "{customer}", deviceId: "{DEVICE}") {{ deviceId hosts {{ endpointId }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceInstalledSoftware(customerId: "{customer}", deviceId: "{DEVICE}", namePart: "printer", first: 1) {{ totalCount nodes {{ name }} tables {{ endpointId }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceOpenPorts(customerId: "{customer}", deviceId: "{DEVICE}", first: 1) {{ totalCount nodes {{ port }} tables {{ endpointId }} }} }}"#
        ),
    ]
}

/// Every DAI query only the administrator roles may call, for `customer`.
fn administrator_queries(customer: u32) -> Vec<String> {
    vec![
        format!(r#"{{ daiUnknownFingerprintExport(customerId: "{customer}") }}"#),
        format!(
            r#"{{ daiSiteChangeCheck(customerId: "{customer}", name: "Proposed", sensors: []) {{ following {{ id name site }} blocking {{ id name }} countChanging {{ id name }} }} }}"#
        ),
    ]
}

/// Every DAI mutation, for `customer`.
fn mutations(customer: u32) -> Vec<String> {
    vec![
        format!(
            r#"mutation {{ updateDaiAccount(customerId: "{customer}", accountId: "{DEVICE}", revision: "0", privilege: PRIVILEGED) {{ accountId }} }}"#
        ),
        format!(
            r#"mutation {{ setDaiDeviceMachineAccount(customerId: "{customer}", deviceId: "{DEVICE}", version: "0", account: "PC$@CORP.EXAMPLE") }}"#
        ),
        format!(
            r#"mutation {{ removeDaiDeviceMachineAccount(customerId: "{customer}", deviceId: "{DEVICE}", version: "0") }}"#
        ),
        format!(
            r#"mutation {{ replaceDaiNetbiosRealms(customerId: "{customer}", revision: "0", entries: []) }}"#
        ),
        format!(
            r#"mutation {{ setDaiDeviceClassification(customerId: "{customer}", deviceId: "{DEVICE}", version: "0", input: {{}}) }}"#
        ),
        format!(
            r#"mutation {{ updateDaiCustomerSettings(customerId: "{customer}", revision: "0", input: {{
                observationKinds: [], deviceAccountIdentification: true, inactivityMultiplier: 2,
                noLeaseInactivitySecs: "3600", evidenceAgingSecs: "86400", kerberosPreauthRealms: []
            }}) {{ revision observationKinds {{ kind enabled enabledAt }} }} }}"#
        ),
        format!(
            r#"mutation {{ updateDaiCheckSettings(customerId: "{customer}", revision: "0", input: {{
                eolOs: {{ enabled: true, gradeFloor: MEDIUM }},
                endpointMissing: {{ enabled: false, days: 7, gradeFloor: MEDIUM }},
                criticalWithoutOwner: {{ enabled: true }},
                mobileInServerRange: {{ enabled: false, ranges: [], gradeFloor: MEDIUM }},
                privilegedGroupAdded: {{ enabled: true, days: 7 }}
            }}) {{ revision checks {{ kind days }} }} }}"#
        ),
        format!(
            r#"mutation {{ createDaiSite(customerId: "{customer}", name: "North", sensors: []) {{ token }} }}"#
        ),
        format!(
            r#"mutation {{ updateDaiSite(customerId: "{customer}", token: "nosuchst", name: "North", sensors: []) {{ token }} }}"#
        ),
        format!(r#"mutation {{ removeDaiSite(customerId: "{customer}", token: "nosuchst") }}"#),
        format!(
            r#"mutation {{ replaceDaiSharedIps(customerId: "{customer}", revision: "0", entries: []) }}"#
        ),
        format!(
            r#"mutation {{ replaceDaiRelaySites(customerId: "{customer}", revision: "0", entries: []) }}"#
        ),
        format!(
            r#"mutation {{ importDaiDevices(customerId: "{customer}", rows: [{{ assetId: "A-1", macs: [], fixedIps: [] }}]) {{ outcome }} }}"#
        ),
        format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{customer}", survivor: "{DEVICE}", others: ["{OTHER_DEVICE}"]) }}"#
        ),
        format!(
            r#"mutation {{ mergeDaiDevices(customerId: "{customer}", survivor: "{DEVICE}", others: ["{OTHER_DEVICE}"], context: {{ owner: "Kim" }}) }}"#
        ),
        format!(
            r#"mutation {{ setDaiDeviceContext(customerId: "{customer}", deviceId: "{DEVICE}", version: "0", input: {{ owner: "Kim" }}) }}"#
        ),
        format!(
            r#"mutation {{ updateDaiDeviceContexts(customerId: "{customer}", deviceIds: ["{DEVICE}"], input: {{ owner: "Kim" }}) }}"#
        ),
        format!(
            r#"mutation {{ splitDaiDevice(customerId: "{customer}", deviceId: "{DEVICE}", identifiers: [{{ kind: MAC, value: "02:00:00:00:00:01" }}]) }}"#
        ),
        format!(
            r#"mutation {{ setDaiDeviceStates(customerId: "{customer}", deviceIds: ["{DEVICE}"], verdict: CONFIRMED) }}"#
        ),
        format!(
            r#"mutation {{ removeDaiService(customerId: "{customer}", deviceId: "{DEVICE}", port: 80, protocol: 6) }}"#
        ),
        format!(
            r#"mutation {{ ignoreDaiRangeCandidate(customerId: "{customer}", range: "10.1.0.0/16", account: "alice") }}"#
        ),
        format!(
            r#"mutation {{ unignoreDaiRangeCandidate(customerId: "{customer}", range: "10.1.0.0/16") }}"#
        ),
        format!(
            r#"mutation {{ setDaiFingerprintLabel(customerId: "{customer}", kind: DHCP, fingerprintHash: "{HASH}", label: {{ deviceType: SERVER }}) }}"#
        ),
        format!(
            r#"mutation {{ removeDaiFingerprintLabel(customerId: "{customer}", kind: SYN, fingerprintHash: "{HASH}") }}"#
        ),
        format!(
            r#"mutation {{ dismissDaiSharedIpCandidate(customerId: "{customer}", site: "nosuchst", ip: "10.0.0.1") }}"#
        ),
        format!(
            r#"mutation {{ setDaiConflictState(customerId: "{customer}", conflictId: "{DEVICE}", version: "1", state: DISMISSED) }}"#
        ),
        format!(
            r#"mutation {{ dismissDaiDuplicateCandidate(customerId: "{customer}", deviceIds: ["{DEVICE}", "{OTHER_DEVICE}"]) }}"#
        ),
        format!(
            r#"mutation {{ replaceDaiNetworkSites(customerId: "{customer}", revision: "0", rows: []) }}"#
        ),
        format!(
            r#"mutation {{ setDaiDomainController(customerId: "{customer}", endpointId: "{DEVICE}", denied: true) }}"#
        ),
    ]
}

/// Returns the revision of the check settings of [`CUSTOMER`].
fn check_revision(store: &Store) -> u64 {
    let checks = store.dai_checks(CUSTOMER, wall_clock()).unwrap();
    checks.settings.revision
}

fn is_forbidden(res: &async_graphql::Response) -> bool {
    for error in res
        .errors
        .iter()
        .filter(|error| error.message == "Forbidden")
    {
        super::accounts::assert_refusal(
            error,
            "Forbidden",
            &serde_json::Value::Null,
            &["PC$@CORP.EXAMPLE", "printer"],
        );
    }
    res.errors.iter().any(|error| error.message == "Forbidden")
}

#[tokio::test]
async fn every_query_refuses_a_caller_without_a_role() {
    let schema = TestSchema::new().await;
    for query in queries(CUSTOMER)
        .into_iter()
        .chain(administrator_queries(CUSTOMER))
    {
        let res = schema.schema.execute(query.clone()).await;
        assert!(is_forbidden(&res), "{query}: {:?}", res.errors);
    }
}

#[tokio::test]
async fn every_query_answers_each_of_the_four_roles() {
    let schema = TestSchema::new().await;
    sensor(&schema.store(), "a.example.com", CUSTOMER);
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for query in queries(CUSTOMER) {
            let res = run_as(&schema, &query, role, &[CUSTOMER]).await;
            assert!(res.errors.is_empty(), "{role:?} {query}: {:?}", res.errors);
        }
    }
}

#[tokio::test]
async fn every_mutation_refuses_the_manager_and_the_monitor() {
    let schema = TestSchema::new().await;
    for role in [Role::SecurityManager, Role::SecurityMonitor] {
        for mutation in mutations(CUSTOMER)
            .into_iter()
            .chain(administrator_queries(CUSTOMER))
        {
            let res = run_as(&schema, &mutation, role, &[CUSTOMER]).await;
            assert!(is_forbidden(&res), "{role:?} {mutation}: {:?}", res.errors);
        }
    }
    let store = schema.store();
    assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 0);
    assert_eq!(check_revision(&store), 0);
    assert_eq!(store.dai_sites(CUSTOMER).unwrap(), Vec::new());
    assert_eq!(store.dai_ignored_ranges(CUSTOMER).unwrap(), Vec::new());
}

#[tokio::test]
async fn every_mutation_works_for_both_administrator_roles() {
    for role in [Role::SystemAdministrator, Role::SecurityAdministrator] {
        let schema = TestSchema::new().await;
        for mutation in mutations(CUSTOMER) {
            let res = run_as(&schema, &mutation, role, &[CUSTOMER]).await;
            assert!(!is_forbidden(&res), "{role:?} {mutation}: {:?}", res.errors);
        }
        for query in administrator_queries(CUSTOMER) {
            let res = run_as(&schema, &query, role, &[CUSTOMER]).await;
            assert!(res.errors.is_empty(), "{role:?} {query}: {:?}", res.errors);
        }
        // The mutations that need no stored device or site took effect.
        let store = schema.store();
        assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 1);
        assert_eq!(check_revision(&store), 1);
        assert!(
            store
                .dai_sites(CUSTOMER)
                .unwrap()
                .iter()
                .any(|site| site.name == "North")
        );
        assert_eq!(store.dai_relay_sites(CUSTOMER).unwrap().revision, 1);
        assert_eq!(store.dai_shared_ips(CUSTOMER).unwrap().revision, 1);
        assert_eq!(store.dai_network_sites(CUSTOMER).unwrap().revision, 1);
    }
}

#[tokio::test]
async fn a_caller_scoped_to_other_customers_is_forbidden_everywhere() {
    let schema = TestSchema::new().await;
    for role in [
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        for query in queries(CUSTOMER) {
            let res = run_as(&schema, &query, role, &[OTHER]).await;
            assert!(is_forbidden(&res), "{role:?} {query}: {:?}", res.errors);
        }
    }
    for mutation in mutations(CUSTOMER)
        .into_iter()
        .chain(administrator_queries(CUSTOMER))
    {
        let res = run_as(&schema, &mutation, Role::SecurityAdministrator, &[OTHER]).await;
        assert!(is_forbidden(&res), "{mutation}: {:?}", res.errors);
    }

    // One foreign id among the ids refuses the whole call.
    let query = format!(
        r#"{{ daiCustomerSettings(customerIds: ["{OTHER}", "{CUSTOMER}"]) {{ customerId }} }}"#
    );
    let res = run_as(&schema, &query, Role::SecurityMonitor, &[OTHER]).await;
    assert!(is_forbidden(&res), "{:?}", res.errors);
    assert!(res.data.into_json().unwrap().is_null());

    let store = schema.store();
    assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 0);
    assert_eq!(check_revision(&store), 0);
    assert_eq!(store.dai_sites(CUSTOMER).unwrap(), Vec::new());
    assert_eq!(store.dai_ignored_ranges(CUSTOMER).unwrap(), Vec::new());
}

#[tokio::test]
async fn every_mutation_is_refused_while_the_customer_is_being_deleted() {
    let schema = TestSchema::new().await;
    put_running_job(&schema.store(), CUSTOMER, &[]);
    for mutation in mutations(CUSTOMER) {
        let res = schema.execute_as_system_admin(&mutation).await;
        assert_locked(&res);
        if mutation.contains("updateDaiAccount")
            || mutation.contains("DaiDeviceMachineAccount")
            || mutation.contains("replaceDaiNetbiosRealms")
            || mutation.contains("replaceDaiSharedIps")
            || mutation.contains("DaiFingerprintLabel")
            || mutation.contains("dismissDaiSharedIpCandidate")
            || mutation.contains("dismissDaiDuplicateCandidate")
        {
            assert_eq!(res.errors.len(), 1);
            super::accounts::assert_refusal(
                &res.errors[0],
                &format!(
                    "the data of customer {CUSTOMER} is being deleted; its nodes, services, channels, packet holds, time series generation policies, models and training definitions cannot change until the deletion completes"
                ),
                &serde_json::json!({"code": "CUSTOMER_DELETION_IN_PROGRESS"}),
                &["PC$@CORP.EXAMPLE"],
            );
        }
    }
    let check = format!(
        r#"{{ daiSiteChangeCheck(customerId: "{CUSTOMER}", name: "Proposed", sensors: []) {{ blocking {{ id }} }} }}"#
    );
    assert_locked(&schema.execute_as_system_admin(&check).await);
    // The reads still answer.
    for query in queries(CUSTOMER).into_iter().chain(
        administrator_queries(CUSTOMER)
            .into_iter()
            .filter(|query| !query.contains("daiSiteChangeCheck")),
    ) {
        let res = schema.execute_as_system_admin(&query).await;
        assert!(res.errors.is_empty(), "{query}: {:?}", res.errors);
    }
    {
        let store = schema.store();
        assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 0);
        assert_eq!(check_revision(&store), 0);
        assert_eq!(store.dai_sites(CUSTOMER).unwrap(), Vec::new());
        assert_eq!(store.dai_relay_sites(CUSTOMER).unwrap().revision, 0);
        assert_eq!(store.dai_shared_ips(CUSTOMER).unwrap().revision, 0);
        assert_eq!(store.dai_network_sites(CUSTOMER).unwrap().revision, 0);
        assert_eq!(store.dai_ignored_ranges(CUSTOMER).unwrap(), Vec::new());
    }

    // Another customer's writes are not held up.
    for mutation in mutations(OTHER) {
        let res = schema.execute_as_system_admin(&mutation).await;
        assert_not_locked(&res);
    }
}

#[tokio::test]
async fn every_mutation_waits_for_the_dai_writes_lock() {
    let schema = TestSchema::new().await;
    for mutation in mutations(CUSTOMER) {
        let before = schema.store().dai_settings(CUSTOMER).unwrap().revision;
        let checks_before = check_revision(&schema.store());
        let guard = schema.hold_dai_writes_lock().await;
        let schema = &schema;
        let mutation = mutation.as_str();
        let (_res, ()) = tokio::join!(schema.execute_as_system_admin(mutation), async move {
            // Waits until the write waits for the lock the test holds.
            while schema.dai_writes_lock_users() < 2 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                schema.store().dai_settings(CUSTOMER).unwrap().revision,
                before,
                "{mutation}"
            );
            assert_eq!(check_revision(&schema.store()), checks_before, "{mutation}");
            drop(guard);
        });
        assert_eq!(schema.dai_writes_lock_users(), 0, "{mutation}");
    }
    // The writes ran once the lock was free.
    let store = schema.store();
    assert_eq!(store.dai_settings(CUSTOMER).unwrap().revision, 1);
    assert_eq!(check_revision(&store), 1);
    assert_eq!(store.dai_relay_sites(CUSTOMER).unwrap().revision, 1);
    assert_eq!(store.dai_network_sites(CUSTOMER).unwrap().revision, 1);
}

#[tokio::test]
async fn vocabulary_is_installation_wide_and_requires_a_dai_role() {
    let schema = TestSchema::new().await;
    let query = "{ daiClassificationVocabulary { osNames { name family versions } vendors } }";
    assert!(is_forbidden(&schema.schema.execute(query).await));
    for role in [
        Role::SystemAdministrator,
        Role::SecurityAdministrator,
        Role::SecurityManager,
        Role::SecurityMonitor,
    ] {
        let res = run_as(&schema, query, role, &[OTHER]).await;
        assert!(res.errors.is_empty(), "{role:?}: {:?}", res.errors);
    }
}

#[tokio::test]
async fn a_new_field_checks_the_customer_before_its_other_arguments() {
    let schema = TestSchema::new().await;
    let ids = vec![DEVICE; 101];
    let requests = vec![r#"{ endpointId: "printer" }"#; 1001].join(", ");
    for query in [
        format!(
            r#"{{ daiResolveHost(customerId: "{CUSTOMER}", requests: [{requests}]) {{ __typename }} }}"#
        ),
        format!(
            r#"{{ daiChanges(customerId: "{CUSTOMER}", order: OLDEST_FIRST, limit: 0) {{ lastSeq }} }}"#
        ),
        format!(
            r#"{{ daiNames(customerId: "{CUSTOMER}", deviceIds: {ids:?}, accountIds: []) {{ devices {{ name }} }} }}"#
        ),
        format!(
            r#"{{ daiDeviceChanges(customerId: "{CUSTOMER}", deviceId: "printer", first: 101) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiConflicts(customerId: "{CUSTOMER}", after: "printer") {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiIpOnlyNetworks(customerId: "{CUSTOMER}", filter: {{ network: "printer" }}, first: 101) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiDeviceByEndpoint(customerId: "{CUSTOMER}", endpointId: "printer") {{ deviceId }} }}"#
        ),
        format!(
            r#"{{ daiDeviceHostInfo(customerId: "{CUSTOMER}", deviceId: "printer") {{ deviceId }} }}"#
        ),
        format!(
            r#"{{ daiDeviceInstalledSoftware(customerId: "{CUSTOMER}", deviceId: "printer", first: 101) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiDeviceOpenPorts(customerId: "{CUSTOMER}", deviceId: "printer", after: "printer") {{ totalCount }} }}"#
        ),
        format!(
            r#"mutation {{ setDaiConflictState(customerId: "{CUSTOMER}", conflictId: "printer", version: "1", state: OPEN) }}"#
        ),
        format!(
            r#"mutation {{ replaceDaiNetworkSites(customerId: "{CUSTOMER}", revision: "0", rows: [{{ network: "printer", site: "" }}]) }}"#
        ),
        format!(
            r#"mutation {{ setDaiDomainController(customerId: "{CUSTOMER}", endpointId: "printer", denied: true) }}"#
        ),
        format!(
            r#"{{ daiLogonSessions(customerId: "{CUSTOMER}", deviceId: "printer", accountId: "printer", from: "2026-11-27T00:00:00Z", to: "2026-11-26T00:00:00Z", first: 101) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiDeviceNetworkLogons(customerId: "{CUSTOMER}", deviceId: "printer", first: 101) {{ totalCount }} }}"#
        ),
        format!(
            r#"{{ daiAccountChanges(customerId: "{CUSTOMER}", accountId: "printer", first: 101) {{ totalCount }} }}"#
        ),
        format!(r#"{{ daiPrivilegedDomains(customerId: "{CUSTOMER}") {{ domainSid }} }}"#),
    ] {
        let res = run_as(&schema, &query, Role::SecurityAdministrator, &[OTHER]).await;
        assert_eq!(res.errors.len(), 1, "{query}: {:?}", res.errors);
        assert!(is_forbidden(&res), "{query}: {:?}", res.errors);
    }
}
