//! Test helpers that write complete training definitions: one of the
//! `http_url` clustering model type and custom ones of each method, every
//! value set, with a window the default Data Store retention keeps.

use std::sync::LazyLock;

use jiff::Timestamp;

/// The `[csv]` table `http_url` version 4 fixes, as a definition writes it.
pub(crate) const HTTP_URL_CSV: &str = r#"[csv]
reader = { delimiter = 9, quote = 0 }
prefix_columns = [14, 15]
slot_sizes = [60]
time_column = 0
count_columns = [0]
format = [
  { name = "time", data_type = "utf8", weight = 0.0 },
  { name = "source", data_type = "utf8", weight = 0.0 },
  { name = "orig_addr", data_type = "utf8", weight = 0.0 },
  { name = "orig_port", data_type = "enum", weight = 0.0 },
  { name = "resp_addr", data_type = "utf8", weight = 0.0 },
  { name = "resp_port", data_type = "enum", weight = 0.0 },
  { name = "proto", data_type = "enum", weight = 0.0 },
  { name = "start_time", data_type = "utf8", weight = 0.0 },
  { name = "duration", data_type = "int64", weight = 0.0 },
  { name = "orig_pkts", data_type = "int64", weight = 0.0 },
  { name = "resp_pkts", data_type = "int64", weight = 0.0 },
  { name = "orig_l2_bytes", data_type = "int64", weight = 0.0 },
  { name = "resp_l2_bytes", data_type = "int64", weight = 0.0 },
  { name = "method", data_type = "enum", weight = 0.0 },
  { name = "host", data_type = "utf8", weight = 1.0 },
  { name = "uri", data_type = "utf8", weight = 2147483647.0 },
  { name = "referer", data_type = "utf8", weight = 0.0 },
  { name = "version", data_type = "utf8", weight = 0.0 },
  { name = "user_agent", data_type = "utf8", weight = 0.0 },
  { name = "request_len", data_type = "int64", weight = 0.0 },
  { name = "response_len", data_type = "int64", weight = 0.0 },
  { name = "status_code", data_type = "int64", weight = 0.0 },
  { name = "status_msg", data_type = "utf8", weight = 0.0 },
  { name = "username", data_type = "utf8", weight = 0.0 },
  { name = "password", data_type = "utf8", weight = 0.0 },
  { name = "cookie", data_type = "utf8", weight = 0.0 },
  { name = "content_encoding", data_type = "utf8", weight = 0.0 },
  { name = "content_type", data_type = "utf8", weight = 0.0 },
  { name = "cache_control", data_type = "utf8", weight = 0.0 },
  { name = "filenames", data_type = "utf8", weight = 0.0 },
  { name = "mime_types", data_type = "utf8", weight = 0.0 },
  { name = "body", data_type = "utf8", weight = 0.0 },
  { name = "state", data_type = "utf8", weight = 0.0 },
  { name = "request_header_names", data_type = "utf8", weight = 0.0 },
  { name = "accept", data_type = "utf8", weight = 0.0 },
  { name = "connection", data_type = "utf8", weight = 0.0 },
  { name = "accept_encoding", data_type = "utf8", weight = 0.0 },
  { name = "accept_language", data_type = "utf8", weight = 0.0 },
  { name = "pragma", data_type = "utf8", weight = 0.0 },
  { name = "file_sha256", data_type = "utf8", weight = 0.0 },
  { name = "omitted_files", data_type = "int64", weight = 0.0 },
  { name = "input_port", data_type = "utf8", weight = 0.0 },
  { name = "channel_vlan", data_type = "utf8", weight = 0.0 },
  { name = "vlan", data_type = "utf8", weight = 0.0 },
]
"#;

/// The `numbers_of_top_n` `http_url` version 4 fixes.
const HTTP_URL_TOP_N: &str = "[30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30]";

/// The window every test definition reads: the seven days from midnight UTC
/// two weeks ago, fixed for the test binary so that texts built at different
/// times compare equal.
pub(crate) static WINDOW: LazyLock<(String, String)> = LazyLock::new(|| {
    const DAY: i64 = 24 * 60 * 60;
    let midnight = Timestamp::now().as_second().div_euclid(DAY) * DAY;
    let day = |days_ago: i64| {
        Timestamp::from_second(midnight - days_ago * DAY)
            .expect("a recent day is a time")
            .to_string()
    };
    (day(14), day(7))
});

/// Returns the `window_start` of [`WINDOW`].
pub(crate) fn window_start() -> &'static str {
    &WINDOW.0
}

/// Returns the `window_end` of [`WINDOW`].
pub(crate) fn window_end() -> &'static str {
    &WINDOW.1
}

/// Returns the `[data_store]` table reading `server_name` at `address`.
fn data_store(server_name: &str, address: &str) -> String {
    format!("[data_store]\naddress = \"{address}\"\nserver_name = \"{server_name}\"\n")
}

/// Returns `template` with each top-level line of `extra` in place of the
/// line of its key, or after the window when the template has no such line.
fn with_extra(template: &str, extra: &str) -> String {
    let mut text = template.to_string();
    for line in extra.lines().filter(|line| !line.trim().is_empty()) {
        let key = line.split('=').next().unwrap_or_default().trim();
        let prefix = format!("{key} =");
        if let Some(old) = text.lines().find(|l| l.starts_with(&prefix)) {
            let old = old.to_string();
            text = text.replacen(&old, line, 1);
        } else {
            let anchor = format!("window_end = \"{}\"\n", window_end());
            text = text.replacen(&anchor, &format!("{anchor}{line}\n"), 1);
        }
    }
    text
}

/// Returns the sources `sources` as a TOML list.
fn source_list(sources: &[&str]) -> String {
    serde_json::to_string(sources).expect("a list of strings serializes")
}

/// Returns a complete `http_url` version 4 definition reading `sources` from
/// the Data Store `server_name` at `address`, with the top-level lines of
/// `extra` in place of those of their keys, or after the window.
pub(crate) fn http_url_definition(
    sources: &[&str],
    server_name: &str,
    address: &str,
    extra: &str,
) -> String {
    let template = format!(
        r#"type = "http_url"
type_version = 4
raw_event_kind = "http"
method = "multidimension"
sources = {sources}
window_start = "{start}"
window_end = "{end}"
batch_size = 1000000
max_event_id_num = 50
numbers_of_top_n = {HTTP_URL_TOP_N}
precision = 2
min_token_length = 2
max_data_len = 30
long_pattern_len = 16000
algorithm = "dbscan"
eps = 5.0

{data_store}
{HTTP_URL_CSV}"#,
        sources = source_list(sources),
        start = window_start(),
        end = window_end(),
        data_store = data_store(server_name, address),
    );
    with_extra(&template, extra)
}

/// Returns a complete definition with the named CSV columns in order.
pub(crate) fn csv_definition(names: &[&str]) -> String {
    let template = http_url_definition(&[], "001.giganto.test", "127.0.0.1:0", "");
    let (preamble, _) = template
        .split_once("[csv]")
        .expect("the template has CSV settings");
    let format = names
        .iter()
        .map(|name| format!("{{ name = {name:?}, data_type = \"enum\", weight = 1.0 }}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{preamble}[csv]\nformat = [{format}]")
}

/// Returns a complete custom `prefix` definition reading the log `log_kind`
/// of `sources` from the Data Store `server_name` at `address`, with `extra`
/// top-level lines in place of those of their keys, or after the window.
pub(crate) fn prefix_definition(
    sources: &[&str],
    log_kind: &str,
    server_name: &str,
    address: &str,
    extra: &str,
) -> String {
    let template = format!(
        r#"type = "custom"
raw_event_kind = "log"
log_kind = "{log_kind}"
method = "prefix"
sources = {sources}
window_start = "{start}"
window_end = "{end}"
batch_size = 1000000
max_event_id_num = 25
min_token_length = 2
long_pattern_len = 16000

{data_store}"#,
        sources = source_list(sources),
        start = window_start(),
        end = window_end(),
        data_store = data_store(server_name, address),
    );
    with_extra(&template, extra)
}

/// Returns a complete custom `timeseries` definition reading the time series
/// generation policies `sources` from the Data Store `server_name` at
/// `address`, with `extra` top-level lines in place of those of their keys,
/// or after the window.
pub(crate) fn custom_timeseries_definition(
    sources: &[&str],
    server_name: &str,
    address: &str,
    extra: &str,
) -> String {
    let template = format!(
        r#"type = "custom"
raw_event_kind = "conn"
method = "timeseries"
sources = {sources}
window_start = "{start}"
window_end = "{end}"
batch_size = 1000000
max_event_id_num = 25
algorithm = "dbscan"
eps = 2.0
precision = 2
numbers_of_top_n = []
slot_size = 900
min_cluster_size = 3
transform = "none"

{data_store}"#,
        sources = source_list(sources),
        start = window_start(),
        end = window_end(),
        data_store = data_store(server_name, address),
    );
    with_extra(&template, extra)
}

/// Returns a complete definition of the time-series type `type_id` version
/// 1, `server_daily_tls` or another daily TLS type grouping by `group_by`
/// (`source` or `destination`) with the threat role `threat_role`, reading
/// the time series generation policies `sources` from the Data Store
/// `server_name` at `address`, with `extra` top-level lines in place of
/// those of their keys, or after the window. `eps` is the value the type
/// fixes, or `2.0` for a type the catalog does not have.
pub(crate) fn daily_tls_definition(
    (type_id, group_by, threat_role): (&str, &str, &str),
    sources: &[&str],
    server_name: &str,
    address: &str,
    extra: &str,
) -> String {
    let eps = fixed_eps(type_id).unwrap_or(2.0);
    let template = format!(
        r#"type = "{type_id}"
type_version = 1
raw_event_kind = "tls"
method = "timeseries"
sources = {sources}
window_start = "{start}"
window_end = "{end}"
batch_size = 1000000
max_event_id_num = 50
algorithm = "dbscan"
eps = {eps:?}
precision = 2
numbers_of_top_n = []
slot_size = 300
group_by = "{group_by}"
threat_role = "{threat_role}"
min_cluster_size = 3
transform = "none"

{data_store}"#,
        sources = source_list(sources),
        start = window_start(),
        end = window_end(),
        data_store = data_store(server_name, address),
    );
    with_extra(&template, extra)
}

/// Returns the `eps` the time-series type `type_id` fixes, or `None` if the
/// catalog has no such type or the type fixes no `eps`.
fn fixed_eps(type_id: &str) -> Option<f64> {
    review_database::time_series_type(type_id)?
        .fixed
        .iter()
        .find(|fixed| fixed.key == "eps")
        .and_then(|fixed| match fixed.value {
            review_database::DefinitionValue::Float(eps) => Some(eps),
            _ => None,
        })
}

/// Returns a complete `server_daily_tls` version 1 definition, as
/// [`daily_tls_definition`] writes it.
pub(crate) fn server_daily_tls_definition(
    sources: &[&str],
    server_name: &str,
    address: &str,
    extra: &str,
) -> String {
    daily_tls_definition(
        ("server_daily_tls", "destination", "target"),
        sources,
        server_name,
        address,
        extra,
    )
}

/// Returns a host recipe definition using the catalog's fixed and default values.
pub(crate) fn host_definition(
    os: &str,
    custom: bool,
    scope: &str,
    server_name: &str,
    address: &str,
) -> String {
    let id = format!("process_command_line_{os}");
    let recipe = review_database::clustering_model_type(&id).unwrap();
    let mut table = toml::Table::new();
    for fixed in recipe.fixed {
        let value = crate::graphql::clustering_model_type::value_text(&fixed.value);
        let parsed: toml::Table = format!("value = {value}").parse().unwrap();
        table.insert(fixed.key.to_owned(), parsed.get("value").unwrap().clone());
    }
    for operator in recipe.operator_values {
        if let Some(default) = operator.default.as_ref() {
            let value = crate::graphql::clustering_model_type::value_text(default);
            let parsed: toml::Table = format!("value = {value}").parse().unwrap();
            table.insert(
                operator.name.to_owned(),
                parsed.get("value").unwrap().clone(),
            );
        }
    }
    table.insert("type".into(), if custom { "custom" } else { &id }.into());
    if !custom {
        table.insert("type_version".into(), i64::from(recipe.version).into());
    }
    let scope: toml::Table = format!("endpoint_scope = {scope}").parse().unwrap();
    table.insert(
        "endpoint_scope".into(),
        scope.get("endpoint_scope").unwrap().clone(),
    );
    table.insert("window_start".into(), window_start().into());
    table.insert("window_end".into(), window_end().into());
    let store: toml::Table = data_store(server_name, address).parse().unwrap();
    table.insert(
        "data_store".into(),
        store.get("data_store").unwrap().clone(),
    );
    toml::to_string(&table).unwrap()
}

/// Writes a current policy without enrolling any endpoints or verifying its JWS.
pub(crate) fn write_group_policy(
    store: &review_database::Store,
    customer_id: u32,
    group: &str,
    jws: &str,
    version: u64,
) {
    store
        .write_senta_endpoint_current_document(
            &review_database::SentaEndpointCurrentDocument {
                customer_id,
                typ: "senta-policy".into(),
                target: format!("group:{group}"),
                recovery_epoch: 0,
                version,
                jws: jws.into(),
                put_at: 0,
            },
            &[],
        )
        .unwrap();
}

/// Returns a catalog definition from its fixed values and operator defaults.
pub(crate) fn catalog_definition(
    id: &str,
    sources: &[&str],
    server_name: &str,
    address: &str,
) -> String {
    let recipe = review_database::clustering_model_type(id).unwrap();
    let mut table = toml::Table::new();
    for (key, value) in recipe.fixed.iter().map(|v| (v.key, &v.value)).chain(
        recipe
            .operator_values
            .iter()
            .filter_map(|v| v.default.as_ref().map(|value| (v.name, value))),
    ) {
        let text = crate::graphql::clustering_model_type::value_text(value);
        let parsed: toml::Table = format!("value = {text}").parse().unwrap();
        table.insert(key.to_string(), parsed.get("value").unwrap().clone());
    }
    table.insert("type".into(), id.into());
    table.insert("type_version".into(), i64::from(recipe.version).into());
    table.insert("sources".into(), toml::Value::try_from(sources).unwrap());
    table.insert("window_start".into(), window_start().into());
    table.insert("window_end".into(), window_end().into());
    let store: toml::Table = data_store(server_name, address).parse().unwrap();
    table.insert(
        "data_store".into(),
        store.get("data_store").unwrap().clone(),
    );
    toml::to_string(&table).unwrap()
}

/// Returns a custom HTTP definition using a column transform or joint distance.
pub(crate) fn custom_csv_definition(text: &str, joint: bool) -> String {
    let mut table: toml::Table = text.parse().unwrap();
    table.insert("type".into(), "custom".into());
    table.remove("type_version");
    if joint {
        table.insert("algorithm".into(), "dbscan".into());
        table.insert("eps".into(), 0.4.into());
    }
    let csv = table.get_mut("csv").unwrap().as_table_mut().unwrap();
    if joint {
        csv.insert(
            "mixed_distance".into(),
            toml::Value::Table(toml::Table::from_iter([(
                "prefix_distance_cap".into(),
                8.into(),
            )])),
        );
    } else {
        csv.get_mut("format")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .get_mut(8)
            .unwrap()
            .as_table_mut()
            .unwrap()
            .insert("transform".into(), "log1p".into());
    }
    toml::to_string(&table).unwrap()
}

/// Returns a custom HTTP definition that clusters by joint distance, or by
/// centroids, holding `min_cluster_size` if given.
pub(crate) fn min_cluster_size_definition(
    text: &str,
    joint: bool,
    min_cluster_size: Option<i64>,
) -> String {
    let mut table: toml::Table = custom_csv_definition(text, joint).parse().unwrap();
    if !joint {
        // Without prefix columns, the clusters form around centroids.
        let csv = table.get_mut("csv").unwrap().as_table_mut().unwrap();
        csv.remove("prefix_columns").unwrap();
    }
    if let Some(size) = min_cluster_size {
        table.insert("min_cluster_size".into(), size.into());
    }
    toml::to_string(&table).unwrap()
}
