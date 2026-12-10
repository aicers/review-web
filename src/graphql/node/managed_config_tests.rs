//! Tests of the node surface Siro and `flared` read: the two kinds, the
//! node's platform, the managed-config digests, and the observed values every
//! node write keeps.

use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    sync::Arc,
};

use review_database::ExternalServiceKind;
use review_protocol::types::capability::{
    PLATFORM_LINUX_AARCH64, PLATFORM_LINUX_X86_64, PLATFORM_MACOS_AARCH64, ROLLBACK_SUPERVISOR,
};
use serde_json::{Value, json};

use super::test_support::{installed_service, node_draft_input, node_input, put_node, stored_node};
use crate::graphql::TestSchema;

const SIRO_HOST: &str = "siro.example.com";
/// The digest the host reported for the config it last applied.
const APPLIED_DIGEST: &str = "5d41402abc4b2a76b9719d911017c592aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const APPLIED_PORT: u16 = 38380;
const APPLIED_DRAFT: &str = "[server]\nlisten = \"0.0.0.0:38380\"\n";
const EDITED_DRAFT: &str = "[server]\nlisten = \"0.0.0.0:38389\"\n";
/// The lowercase hex SHA-256 of `a = 1\n`.
const A_EQ_1_DIGEST: &str = "cb78bd8a17f7b751fe0d4663366dcbc257204033ef7ddd64b1f2969573b5b2e2";
/// The lowercase hex SHA-256 of zero bytes.
const EMPTY_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Answers the capability read per hostname, failing for a hostname it has
/// no answer for, and the node address read for every hostname.
struct PlatformStub {
    capabilities: HashMap<String, BTreeSet<String>>,
}

impl PlatformStub {
    fn shared(answers: &[(&str, &[&str])]) -> crate::graphql::SharedAgentManager {
        Arc::new(Self {
            capabilities: answers
                .iter()
                .map(|(host, tags)| {
                    (
                        (*host).to_string(),
                        tags.iter().map(|tag| (*tag).to_string()).collect(),
                    )
                })
                .collect(),
        })
    }
}

impl_test_agent_manager! { PlatformStub {
    async fn capabilities(&self, hostname: &str) -> Result<BTreeSet<String>, anyhow::Error> {
        self.capabilities
            .get(hostname)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("the host is not connected"))
    }

    async fn node_addrs(&self, _hostname: &str) -> Result<Vec<IpAddr>, anyhow::Error> {
        Ok(vec!["10.0.0.1".parse().unwrap()])
    }

    async fn update_config(&self, _agent_lookup_key: &str) -> Result<(), anyhow::Error> {
        Ok(())
    }
} }

async fn node(schema: &TestSchema, id: u32, fields: &str) -> Value {
    let res = schema
        .execute_as_system_admin(&format!(r#"{{ node(id: "{id}") {{ {fields} }} }}"#))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    res.data.into_json().unwrap()["node"].clone()
}

/// A Siro row numbered 1 whose host last applied `APPLIED_DRAFT`, reporting
/// `APPLIED_DIGEST` and `APPLIED_PORT`.
fn applied_siro() -> review_database::ExternalService {
    let mut siro = installed_service(
        "001.siro",
        ExternalServiceKind::Siro,
        Some(APPLIED_DRAFT),
        Some(1),
    );
    siro.applied_config_digest = Some(APPLIED_DIGEST.to_string());
    siro.applied_listen_port = Some(APPLIED_PORT);
    siro
}

#[tokio::test]
async fn external_services_carry_the_siro_and_flared_kinds() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "n1",
        Some(SIRO_HOST),
        vec![],
        vec![
            installed_service("001.siro", ExternalServiceKind::Siro, None, Some(1)),
            installed_service("001.flared", ExternalServiceKind::Flared, None, Some(1)),
        ],
    );

    assert_eq!(
        node(&schema, id, "externalServices { key kind lifecycle }").await,
        json!({
            "externalServices": [
                { "key": "001.siro", "kind": "SIRO", "lifecycle": "RUNNING" },
                { "key": "001.flared", "kind": "FLARED", "lifecycle": "RUNNING" },
            ]
        })
    );
}

#[tokio::test]
async fn platform_is_the_value_of_the_one_platform_tag() {
    let schema = TestSchema::new_with_params(
        PlatformStub::shared(&[
            (
                "mac.example.com",
                &[
                    "node.package",
                    "node.package.managed-config",
                    PLATFORM_MACOS_AARCH64,
                ],
            ),
            (
                "linux.example.com",
                &[ROLLBACK_SUPERVISOR, PLATFORM_LINUX_X86_64],
            ),
            ("old.example.com", &["node.package", ROLLBACK_SUPERVISOR]),
            (
                "two.example.com",
                &[PLATFORM_LINUX_X86_64, PLATFORM_LINUX_AARCH64],
            ),
        ]),
        None,
    )
    .await;
    let cases = [
        (Some("mac.example.com"), json!("macos-aarch64")),
        (Some("linux.example.com"), json!("linux-x86_64")),
        // No `platform:` tag, two of them, no applied profile, and a failed
        // capability read are all unknown.
        (Some("old.example.com"), json!(null)),
        (Some("two.example.com"), json!(null)),
        (None, json!(null)),
        (Some("offline.example.com"), json!(null)),
    ];
    for (i, (hostname, expected)) in cases.into_iter().enumerate() {
        let id = put_node(&schema.store(), &format!("n{i}"), hostname, vec![], vec![]);
        assert_eq!(
            node(&schema, id, "platform").await,
            json!({ "platform": expected }),
            "{hostname:?}"
        );
    }
}

#[tokio::test]
async fn draft_digest_hashes_the_draft_of_a_managed_config_row_only() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "n1",
        Some(SIRO_HOST),
        vec![],
        vec![
            installed_service(
                "001.siro",
                ExternalServiceKind::Siro,
                Some("a = 1\n"),
                Some(1),
            ),
            installed_service("002.siro", ExternalServiceKind::Siro, None, Some(2)),
            installed_service("001.flared", ExternalServiceKind::Flared, Some(""), Some(1)),
            installed_service(
                "001.giganto",
                ExternalServiceKind::DataStore,
                Some("a = 1\n"),
                Some(1),
            ),
            installed_service(
                "ti",
                ExternalServiceKind::TiContainer,
                Some("a = 1\n"),
                None,
            ),
        ],
    );

    assert_eq!(
        node(&schema, id, "externalServices { key draftDigest }").await,
        json!({
            "externalServices": [
                { "key": "001.siro", "draftDigest": A_EQ_1_DIGEST },
                { "key": "002.siro", "draftDigest": null },
                { "key": "001.flared", "draftDigest": EMPTY_DIGEST },
                { "key": "001.giganto", "draftDigest": null },
                { "key": "ti", "draftDigest": null },
            ]
        })
    );
}

#[tokio::test]
async fn applied_config_digest_is_the_stored_value() {
    let schema = TestSchema::new().await;
    let id = put_node(
        &schema.store(),
        "n1",
        Some(SIRO_HOST),
        vec![],
        vec![
            applied_siro(),
            installed_service("001.flared", ExternalServiceKind::Flared, Some(""), Some(1)),
        ],
    );

    assert_eq!(
        node(&schema, id, "externalServices { key appliedConfigDigest }").await,
        json!({
            "externalServices": [
                { "key": "001.siro", "appliedConfigDigest": APPLIED_DIGEST },
                { "key": "001.flared", "appliedConfigDigest": null },
            ]
        })
    );
}

/// Reads the Siro row's two digests and its listed port.
async fn siro_state(schema: &TestSchema, id: u32) -> (Value, Value, Value) {
    let services = node(
        schema,
        id,
        "externalServices { draftDigest appliedConfigDigest }",
    )
    .await;
    let service = services["externalServices"][0].clone();
    let res = schema
        .execute_as_system_admin("{ externalServiceEndpoints(kind: SIRO) { port } }")
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let port = res.data.into_json().unwrap()["externalServiceEndpoints"][0]["port"].clone();
    (
        service["draftDigest"].clone(),
        service["appliedConfigDigest"].clone(),
        port,
    )
}

/// A draft saved to listen elsewhere moves `draftDigest` and nothing the host
/// reported: the applied digest and the listed port stay, and so does what a
/// node update that leaves the draft alone stores afterwards.
#[tokio::test]
async fn node_writes_keep_the_observed_values() {
    let schema = TestSchema::new_with_params(PlatformStub::shared(&[]), None).await;
    let id = put_node(
        &schema.store(),
        "n1",
        Some(SIRO_HOST),
        vec![],
        vec![applied_siro()],
    );
    let (before, applied, port) = siro_state(&schema, id).await;
    assert_eq!(applied, json!(APPLIED_DIGEST));
    assert_eq!(port, json!(APPLIED_PORT));

    let stored = stored_node(&schema.store(), id);
    let mut edited = stored.clone();
    edited.external_services[0].draft = Some(EDITED_DRAFT.to_string().try_into().unwrap());
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
            node_input(&stored),
            node_draft_input(&edited, true, true)
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let (after_draft, applied, port) = siro_state(&schema, id).await;
    assert_ne!(after_draft, before);
    assert_eq!(
        after_draft,
        json!(super::managed_config_digest(EDITED_DRAFT))
    );
    assert_eq!(applied, json!(APPLIED_DIGEST));
    assert_eq!(port, json!(APPLIED_PORT));
    let saved = stored_node(&schema.store(), id);
    assert_eq!(
        saved.external_services[0].applied_listen_port,
        Some(APPLIED_PORT)
    );

    // A node update that renames the node and leaves the row's draft as is:
    // the new name is saved as a draft, then the node is applied.
    let mut renamed = saved.clone();
    renamed.name_draft = Some("renamed".to_string());
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
            node_input(&saved),
            node_draft_input(&renamed, true, true)
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ applyNode(id: \"{id}\", node: {}) }}",
            node_input(&stored_node(&schema.store(), id))
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let updated = stored_node(&schema.store(), id);
    assert_eq!(updated.name, "renamed");

    let (after_update, applied, port) = siro_state(&schema, id).await;
    assert_eq!(after_update, after_draft);
    assert_eq!(applied, json!(APPLIED_DIGEST));
    assert_eq!(port, json!(APPLIED_PORT));
    assert_eq!(
        updated.external_services[0]
            .applied_config_digest
            .as_deref(),
        Some(APPLIED_DIGEST)
    );
    assert_eq!(
        updated.external_services[0].applied_listen_port,
        Some(APPLIED_PORT)
    );
}

/// A row a node write creates carries neither observed value, even when the
/// client names a stored row's key under a new node.
#[tokio::test]
async fn a_row_created_through_a_node_write_has_no_observed_values() {
    let schema = TestSchema::new().await;
    let id = put_node(&schema.store(), "n1", Some(SIRO_HOST), vec![], vec![]);
    let stored = stored_node(&schema.store(), id);
    let mut edited = stored.clone();
    edited.external_services.push(installed_service(
        "001.siro",
        ExternalServiceKind::Siro,
        Some(APPLIED_DRAFT),
        None,
    ));
    let res = schema
        .execute_as_system_admin(&format!(
            "mutation {{ updateNodeDraft(id: \"{id}\", old: {}, new: {}) }}",
            node_input(&stored),
            node_draft_input(&edited, true, true)
        ))
        .await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);

    let saved = stored_node(&schema.store(), id);
    let siro = &saved.external_services[0];
    assert_eq!(siro.kind, ExternalServiceKind::Siro);
    assert_eq!(siro.applied_config_digest, None);
    assert_eq!(siro.applied_listen_port, None);
}
