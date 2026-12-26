use async_graphql::{Context, Result, SimpleObject, types::ID};
use futures::future::join_all;
use review_database::{self as database, event::Direction};
use tracing::warn;

use super::{
    super::{SharedAgentManager, get_store},
    ExternalServiceKind,
};

/// The endpoint at which one Siro or `flared` instance is reached.
#[derive(Debug, PartialEq, SimpleObject)]
pub(super) struct ExternalServiceEndpoint {
    /// The node the instance's row is on.
    node_id: ID,

    /// The instance's certificate name,
    /// `<instance:03>.<package id>.<hostname>`, for example
    /// `001.siro.host1`.
    server_name: String,

    /// The listen port of the instance's last managed-config apply that passed
    /// the host's health check, as the host reported it.
    ///
    /// It is never read from the draft, so a draft that was changed but not
    /// applied does not move it. Null means the endpoint is not known yet, not
    /// that the host holds no data of the instance.
    port: Option<u16>,

    /// The node's addresses as text, in the order `REview` stored them for the
    /// node; the first is the node's representative address.
    ///
    /// `[]` means `REview` could not answer the node's addresses.
    addrs: Vec<String>,
}

/// One listed row: its node, the hostname of the node's applied profile, its
/// instance number and its stored listen port.
struct ListedRow {
    node_id: u32,
    hostname: String,
    instance: u32,
    port: Option<u16>,
}

/// Returns every row of `kind` that has an instance number on a node with an
/// applied profile, whatever its lifecycle, in node-map order.
///
/// # Errors
///
/// Returns an error if the node map cannot be read.
fn listed_rows(
    store: &database::Store,
    kind: database::ExternalServiceKind,
) -> Result<Vec<ListedRow>> {
    let map = store.node_map();
    let mut rows = Vec::new();
    for entry in map.iter(Direction::Forward, None) {
        let node = entry.map_err(|e| {
            crate::graphql::store_failure::store_failure(
                "cannot read external service endpoint row",
                &e,
            )
        })?;
        let Some(profile) = node.profile.as_ref() else {
            continue;
        };
        for service in &node.external_services {
            if service.kind != kind {
                continue;
            }
            let Some(instance) = service.instance else {
                continue;
            };
            rows.push(ListedRow {
                node_id: node.id,
                hostname: profile.hostname.clone(),
                instance,
                port: service.applied_listen_port,
            });
        }
    }
    Ok(rows)
}

/// Asks the agent manager for one row's node addresses.
///
/// A failure is this element's alone: it is logged, and the element carries
/// no address and keeps its name and port.
async fn endpoint(
    agent_manager: &SharedAgentManager,
    package_id: &str,
    row: ListedRow,
) -> ExternalServiceEndpoint {
    let ListedRow {
        node_id,
        hostname,
        instance,
        port,
    } = row;
    let addrs = match agent_manager.node_addrs(&hostname).await {
        Ok(addrs) => addrs.iter().map(ToString::to_string).collect(),
        Err(e) => {
            warn!(
                "cannot read the addresses of {hostname} for {package_id} instance {instance}: \
                 {e:#}"
            );
            Vec::new()
        }
    };
    ExternalServiceEndpoint {
        node_id: ID(node_id.to_string()),
        server_name: format!("{instance:03}.{package_id}.{hostname}"),
        port,
        addrs,
    }
}

pub(super) async fn load(
    ctx: &Context<'_>,
    kind: ExternalServiceKind,
) -> Result<Vec<ExternalServiceEndpoint>> {
    if !matches!(
        kind,
        ExternalServiceKind::Siro | ExternalServiceKind::Flared
    ) {
        return Err("externalServiceEndpoints accepts only the SIRO and FLARED kinds".into());
    }
    let kind = database::ExternalServiceKind::from(kind);
    let package_id = kind
        .package_id()
        .expect("SIRO and FLARED are each deployed from a package");
    let rows = listed_rows(&*get_store(ctx)?, kind)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let agent_manager = ctx.data::<SharedAgentManager>()?;
    let mut endpoints = join_all(
        rows.into_iter()
            .map(|row| endpoint(agent_manager, package_id, row)),
    )
    .await;
    endpoints.sort_unstable_by(|a, b| a.server_name.cmp(&b.server_name));
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::IpAddr,
        sync::{Arc, Mutex},
    };

    use review_database::{ExternalServiceKind, Lifecycle, Node, NodeProfile, Role};
    use serde_json::{Value, json};

    use super::super::test_support::{installed_service, put_node};
    use crate::graphql::{SharedAgentManager, TestSchema};

    const ADDRS_FAILURE: &str = "the node has no stored addresses";

    /// Every hostname an [`AddrsStub`] was asked about.
    #[derive(Default)]
    struct AddrsReads(Mutex<Vec<String>>);

    impl AddrsReads {
        fn count(&self) -> usize {
            self.0.lock().unwrap().len()
        }
    }

    /// Answers the node address read per hostname and records every hostname
    /// it was asked about. A hostname it has no answer for fails.
    struct AddrsStub {
        reads: Arc<AddrsReads>,
        answers: HashMap<String, Vec<IpAddr>>,
    }

    impl AddrsStub {
        fn boxed(answers: &[(&str, &[&str])]) -> (SharedAgentManager, Arc<AddrsReads>) {
            let reads = Arc::<AddrsReads>::default();
            let stub = Self {
                reads: Arc::clone(&reads),
                answers: answers
                    .iter()
                    .map(|(host, addrs)| {
                        (
                            (*host).to_string(),
                            addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
                        )
                    })
                    .collect(),
            };
            (Arc::new(stub), reads)
        }
    }

    impl_test_agent_manager! { AddrsStub {
        async fn node_addrs(&self, hostname: &str) -> Result<Vec<IpAddr>, anyhow::Error> {
            self.reads.0.lock().unwrap().push(hostname.to_string());
            match self.answers.get(hostname) {
                Some(addrs) => Ok(addrs.clone()),
                None => Err(anyhow::anyhow!(ADDRS_FAILURE).context("reading the node addresses")),
            }
        }
    } }

    /// A row of `kind` numbered `instance`, installed and `RUNNING`, whose
    /// host reported `port` as its healthy listen port.
    fn row(
        kind: ExternalServiceKind,
        host: &str,
        instance: Option<u32>,
        port: Option<u16>,
    ) -> review_database::ExternalService {
        let package = kind.package_id().unwrap();
        let mut service = installed_service(
            &format!("{package}{}@{host}", instance.unwrap_or_default()),
            kind,
            Some("[server]\nlisten = \"0.0.0.0:38389\"\n"),
            instance,
        );
        service.applied_listen_port = port;
        service
    }

    async fn schema_with(answers: &[(&str, &[&str])]) -> (TestSchema, Arc<AddrsReads>) {
        let (stub, reads) = AddrsStub::boxed(answers);
        (TestSchema::new_with_params(stub, None).await, reads)
    }

    fn query(kind: &str) -> String {
        format!("{{ externalServiceEndpoints(kind: {kind}) {{ nodeId serverName port addrs }} }}")
    }

    async fn endpoints(schema: &TestSchema, kind: &str) -> Value {
        let res = schema.execute_as_system_admin(&query(kind)).await;
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        res.data.into_json().unwrap()["externalServiceEndpoints"].clone()
    }

    #[tokio::test]
    async fn lists_an_installed_siro() {
        let host = "host1.example.com";
        let (schema, reads) = schema_with(&[(host, &["10.0.0.9", "10.0.0.1", "::1"])]).await;
        let id = put_node(
            &schema.store(),
            "n1",
            Some(host),
            vec![],
            vec![row(ExternalServiceKind::Siro, host, Some(1), Some(38380))],
        );

        // `addrs` keeps the order the agent manager answered, not a sorted one.
        assert_eq!(
            endpoints(&schema, "SIRO").await,
            json!([{
                "nodeId": id.to_string(),
                "serverName": "001.siro.host1.example.com",
                "port": 38380,
                "addrs": ["10.0.0.9", "10.0.0.1", "::1"],
            }])
        );
        assert_eq!(reads.count(), 1);
    }

    #[tokio::test]
    async fn each_kind_lists_its_own_rows_only() {
        let (schema, _reads) = schema_with(&[
            ("linux.example.com", &["10.0.0.1"]),
            ("mac.example.com", &["10.0.0.2"]),
        ])
        .await;
        let linux = put_node(
            &schema.store(),
            "linux",
            Some("linux.example.com"),
            vec![],
            vec![
                row(
                    ExternalServiceKind::Siro,
                    "linux.example.com",
                    Some(1),
                    Some(38380),
                ),
                installed_service(
                    "giganto1@linux.example.com",
                    ExternalServiceKind::DataStore,
                    None,
                    Some(1),
                ),
            ],
        );
        let mac = put_node(
            &schema.store(),
            "mac",
            Some("mac.example.com"),
            vec![],
            vec![
                row(
                    ExternalServiceKind::Flared,
                    "mac.example.com",
                    Some(2),
                    Some(38381),
                ),
                row(
                    ExternalServiceKind::Flared,
                    "mac.example.com",
                    Some(1),
                    None,
                ),
            ],
        );

        assert_eq!(
            endpoints(&schema, "SIRO").await,
            json!([{
                "nodeId": linux.to_string(),
                "serverName": "001.siro.linux.example.com",
                "port": 38380,
                "addrs": ["10.0.0.1"],
            }])
        );
        assert_eq!(
            endpoints(&schema, "FLARED").await,
            json!([
                {
                    "nodeId": mac.to_string(),
                    "serverName": "001.flared.mac.example.com",
                    "port": null,
                    "addrs": ["10.0.0.2"],
                },
                {
                    "nodeId": mac.to_string(),
                    "serverName": "002.flared.mac.example.com",
                    "port": 38381,
                    "addrs": ["10.0.0.2"],
                },
            ])
        );
    }

    #[tokio::test]
    async fn refuses_other_kinds() {
        let (schema, reads) = schema_with(&[]).await;
        put_node(
            &schema.store(),
            "n1",
            Some("host1.example.com"),
            vec![],
            vec![installed_service(
                "giganto1@host1.example.com",
                ExternalServiceKind::DataStore,
                None,
                Some(1),
            )],
        );

        for kind in ["DATA_STORE", "TI_CONTAINER"] {
            let res = schema.execute_as_system_admin(&query(kind)).await;
            assert_eq!(res.errors.len(), 1, "{kind}: {:?}", res.errors);
            assert_eq!(
                res.errors[0].message,
                "externalServiceEndpoints accepts only the SIRO and FLARED kinds",
                "{kind}"
            );
        }
        assert_eq!(reads.count(), 0);
    }

    /// A row the host has reported no healthy listen port for is still listed,
    /// with `port` null, whatever its lifecycle; a row without an instance
    /// number and a node without an applied profile are not.
    #[tokio::test]
    async fn lists_rows_without_a_port_and_skips_unnumbered_ones() {
        let (schema, _reads) = schema_with(&[
            ("held.example.com", &["10.0.0.1"]),
            ("plain.example.com", &["10.0.0.2"]),
        ])
        .await;
        let mut held = row(ExternalServiceKind::Siro, "held.example.com", Some(3), None);
        held.lifecycle = Lifecycle::Failed;
        let held_id = put_node(
            &schema.store(),
            "held",
            Some("held.example.com"),
            vec![],
            vec![held],
        );
        let mut not_installed = row(
            ExternalServiceKind::Siro,
            "plain.example.com",
            Some(4),
            Some(38380),
        );
        not_installed.lifecycle = Lifecycle::NotInstalled;
        not_installed.installed_version = None;
        not_installed.installed_commit = None;
        let plain_id = put_node(
            &schema.store(),
            "plain",
            Some("plain.example.com"),
            vec![],
            vec![
                not_installed,
                row(
                    ExternalServiceKind::Siro,
                    "plain.example.com",
                    None,
                    Some(38390),
                ),
            ],
        );
        put_node(
            &schema.store(),
            "unapplied",
            None,
            vec![],
            vec![row(
                ExternalServiceKind::Siro,
                "unapplied.example.com",
                Some(1),
                Some(38380),
            )],
        );

        assert_eq!(
            endpoints(&schema, "SIRO").await,
            json!([
                {
                    "nodeId": held_id.to_string(),
                    "serverName": "003.siro.held.example.com",
                    "port": null,
                    "addrs": ["10.0.0.1"],
                },
                {
                    "nodeId": plain_id.to_string(),
                    "serverName": "004.siro.plain.example.com",
                    "port": 38380,
                    "addrs": ["10.0.0.2"],
                },
            ])
        );
    }

    #[tokio::test]
    async fn sorts_by_server_name() {
        let (schema, _reads) = schema_with(&[
            ("zz.example.com", &["10.0.0.26"]),
            ("aa.example.com", &["10.0.0.1"]),
        ])
        .await;
        let zz = put_node(
            &schema.store(),
            "a-node",
            Some("zz.example.com"),
            vec![],
            vec![row(
                ExternalServiceKind::Flared,
                "zz.example.com",
                Some(1),
                Some(38381),
            )],
        );
        let aa = put_node(
            &schema.store(),
            "b-node",
            Some("aa.example.com"),
            vec![],
            vec![row(
                ExternalServiceKind::Flared,
                "aa.example.com",
                Some(1),
                Some(38382),
            )],
        );

        assert_eq!(
            endpoints(&schema, "FLARED").await,
            json!([
                {
                    "nodeId": aa.to_string(),
                    "serverName": "001.flared.aa.example.com",
                    "port": 38382,
                    "addrs": ["10.0.0.1"],
                },
                {
                    "nodeId": zz.to_string(),
                    "serverName": "001.flared.zz.example.com",
                    "port": 38381,
                    "addrs": ["10.0.0.26"],
                },
            ])
        );
    }

    /// A failed address read is its element's alone: the element is kept,
    /// with its name and port and no address.
    #[tokio::test]
    async fn an_address_failure_affects_only_its_element() {
        let (schema, reads) = schema_with(&[("good.example.com", &["10.0.0.1"])]).await;
        let good = put_node(
            &schema.store(),
            "good",
            Some("good.example.com"),
            vec![],
            vec![row(
                ExternalServiceKind::Flared,
                "good.example.com",
                Some(1),
                Some(38381),
            )],
        );
        let bad = put_node(
            &schema.store(),
            "bad",
            Some("bad.example.com"),
            vec![],
            vec![row(
                ExternalServiceKind::Flared,
                "bad.example.com",
                Some(7),
                Some(38383),
            )],
        );

        assert_eq!(
            endpoints(&schema, "FLARED").await,
            json!([
                {
                    "nodeId": good.to_string(),
                    "serverName": "001.flared.good.example.com",
                    "port": 38381,
                    "addrs": ["10.0.0.1"],
                },
                {
                    "nodeId": bad.to_string(),
                    "serverName": "007.flared.bad.example.com",
                    "port": 38383,
                    "addrs": [],
                },
            ])
        );
        assert_eq!(reads.count(), 2);
    }

    /// An embedding that keeps the trait's default refuses every address
    /// read; the query still lists every row.
    #[tokio::test]
    async fn default_backend_lists_rows_without_addresses() {
        let schema = TestSchema::new().await;
        let id = put_node(
            &schema.store(),
            "n1",
            Some("host1.example.com"),
            vec![],
            vec![row(
                ExternalServiceKind::Siro,
                "host1.example.com",
                Some(1),
                Some(38380),
            )],
        );

        assert_eq!(
            endpoints(&schema, "SIRO").await,
            json!([{
                "nodeId": id.to_string(),
                "serverName": "001.siro.host1.example.com",
                "port": 38380,
                "addrs": [],
            }])
        );
    }

    /// Every role `dataStoreEndpoints` admits is admitted, and none is
    /// filtered by customer.
    #[tokio::test]
    async fn admits_every_role_of_data_store_endpoints_across_customers() {
        let host = "host2.example.com";
        let (schema, _reads) = schema_with(&[(host, &["10.0.0.2"])]).await;
        let node = Node {
            host_address: None,
            id: u32::MAX,
            name: "n2".to_string(),
            name_draft: Some("n2".to_string()),
            profile: Some(NodeProfile {
                customer_id: 2,
                description: String::new(),
                hostname: host.to_string(),
            }),
            profile_draft: None,
            agents: vec![],
            external_services: vec![row(ExternalServiceKind::Siro, host, Some(1), Some(38380))],
            creation_time: jiff::Timestamp::now(),
        };
        let id = schema.store().node_map().put(&node).unwrap();
        let expected = json!([{
            "nodeId": id.to_string(),
            "serverName": "001.siro.host2.example.com",
            "port": 38380,
            "addrs": ["10.0.0.2"],
        }]);

        for role in [
            Role::SystemAdministrator,
            Role::SecurityAdministrator,
            Role::SecurityManager,
            Role::SecurityMonitor,
        ] {
            let endpoints = schema
                .execute_as_scoped_user(&query("SIRO"), role, Some(vec![1]))
                .await;
            assert!(
                endpoints.errors.is_empty(),
                "{role:?}: {:?}",
                endpoints.errors
            );
            let data_stores = schema
                .execute_as_scoped_user(
                    "{ dataStoreEndpoints { serverName } }",
                    role,
                    Some(vec![1]),
                )
                .await;
            assert!(
                data_stores.errors.is_empty(),
                "{role:?}: {:?}",
                data_stores.errors
            );
            assert_eq!(
                endpoints.data.into_json().unwrap()["externalServiceEndpoints"],
                expected,
                "{role:?}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_unauthenticated() {
        let host = "host1.example.com";
        let (schema, reads) = schema_with(&[(host, &["10.0.0.1"])]).await;
        put_node(
            &schema.store(),
            "n1",
            Some(host),
            vec![],
            vec![row(ExternalServiceKind::Siro, host, Some(1), Some(38380))],
        );

        let res = schema.schema.execute(query("SIRO")).await;
        assert_eq!(res.errors.len(), 1, "errors: {:?}", res.errors);
        assert_eq!(res.errors[0].message, "Forbidden");
        assert_eq!(reads.count(), 0);
    }
}
