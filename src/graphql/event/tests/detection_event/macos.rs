//! Exact projections of stored macOS bodies, including absent and present empty values.

use super::*;

pub(super) fn macos_process_exec() -> raw_event::MacosProcessExec {
    raw_event::MacosProcessExec {
        action: "future-action".to_string(),
        process_id: Some(u32::MAX),
        image: Some("image-value".to_string()),
        signing_id: Some("signing_id-value".to_string()),
        team_id: Some("team_id-value".to_string()),
        platform_binary: Some(true),
        user_id: Some(u32::MAX),
        user: Some("user-value".to_string()),
        command_line: Some("SECRET-ARG".to_string()),
        args: vec!["secret-argument".to_string(), String::new()],
        args_truncated: Some(true),
        current_directory: Some("current_directory-value".to_string()),
        script_path: Some("script_path-value".to_string()),
        tty: Some("tty-value".to_string()),
        cdhash: Some("cdhash-value".to_string()),
        sha256: Some("sha256-value".to_string()),
        quarantined: Some(true),
        previous_process_key: Some(vec![0, 1, 0xab]),
        parent_process_key: Some(vec![0, 2, 0xcd]),
        parent_process_id: Some(u32::MAX),
        parent_image: Some("parent_image-value".to_string()),
        parent_command_line: Some("SECRET-PARENT".to_string()),
        responsible_process_key: Some(vec![0, 3, 0xef]),
        responsible_image: Some("responsible_image-value".to_string()),
        endpoint: header(1, 2),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn macos_process_exec_preserves_every_field_null_and_empty_value() {
    let full = macos_process_exec();
    let mut empty = full.clone();
    let mut sparse = full.clone();
    empty.action = String::new();
    empty.process_id = Some(0);
    empty.image = Some(String::new());
    empty.signing_id = Some(String::new());
    empty.team_id = Some(String::new());
    empty.platform_binary = Some(false);
    empty.user_id = Some(0);
    empty.user = Some(String::new());
    empty.command_line = Some(String::new());
    empty.args = Vec::new();
    empty.args_truncated = Some(false);
    empty.current_directory = Some(String::new());
    empty.script_path = Some(String::new());
    empty.tty = Some(String::new());
    empty.cdhash = Some(String::new());
    empty.sha256 = Some(String::new());
    empty.quarantined = Some(false);
    empty.previous_process_key = Some(Vec::new());
    empty.parent_process_key = Some(Vec::new());
    empty.parent_process_id = Some(0);
    empty.parent_image = Some(String::new());
    empty.parent_command_line = Some(String::new());
    empty.responsible_process_key = Some(Vec::new());
    empty.responsible_image = Some(String::new());
    sparse.process_id = None;
    sparse.image = None;
    sparse.signing_id = None;
    sparse.team_id = None;
    sparse.platform_binary = None;
    sparse.user_id = None;
    sparse.user = None;
    sparse.command_line = None;
    sparse.args = Vec::new();
    sparse.args_truncated = None;
    sparse.current_directory = None;
    sparse.script_path = None;
    sparse.tty = None;
    sparse.cdhash = None;
    sparse.sha256 = None;
    sparse.quarantined = None;
    sparse.previous_process_key = None;
    sparse.parent_process_key = None;
    sparse.parent_process_id = None;
    sparse.parent_image = None;
    sparse.parent_command_line = None;
    sparse.responsible_process_key = None;
    sparse.responsible_image = None;
    let full_json = json!({
        "action": "future-action",
        "processId": u32::MAX.to_string(),
        "image": "image-value",
        "signingId": "signing_id-value",
        "teamId": "team_id-value",
        "platformBinary": true,
        "userId": u32::MAX.to_string(),
        "user": "user-value",
        "commandLine": "SECRET-ARG",
        "args": ["secret-argument", ""],
        "argsTruncated": true,
        "currentDirectory": "current_directory-value",
        "scriptPath": "script_path-value",
        "tty": "tty-value",
        "cdhash": "cdhash-value",
        "sha256": "sha256-value",
        "quarantined": true,
        "previousProcessKey": "0001ab",
        "parentProcessKey": "0002cd",
        "parentProcessId": u32::MAX.to_string(),
        "parentImage": "parent_image-value",
        "parentCommandLine": "SECRET-PARENT",
        "responsibleProcessKey": "0003ef",
        "responsibleImage": "responsible_image-value",
        "endpoint": header_json("00000000-0000-0000-0000-000000000001", 2),
    });
    let mut empty_json = full_json.clone();
    let mut sparse_json = full_json.clone();
    for field in [
        "action",
        "image",
        "signingId",
        "teamId",
        "user",
        "commandLine",
        "currentDirectory",
        "scriptPath",
        "tty",
        "cdhash",
        "sha256",
        "previousProcessKey",
        "parentProcessKey",
        "parentImage",
        "parentCommandLine",
        "responsibleProcessKey",
        "responsibleImage",
    ] {
        empty_json[field] = json!("");
    }
    for field in ["processId", "userId", "parentProcessId"] {
        empty_json[field] = json!("0");
    }
    for field in ["platformBinary", "argsTruncated", "quarantined"] {
        empty_json[field] = json!(false);
    }
    empty_json["args"] = json!([]);
    for field in [
        "processId",
        "image",
        "signingId",
        "teamId",
        "platformBinary",
        "userId",
        "user",
        "commandLine",
        "argsTruncated",
        "currentDirectory",
        "scriptPath",
        "tty",
        "cdhash",
        "sha256",
        "quarantined",
        "previousProcessKey",
        "parentProcessKey",
        "parentProcessId",
        "parentImage",
        "parentCommandLine",
        "responsibleProcessKey",
        "responsibleImage",
    ] {
        sparse_json[field] = json!(null);
    }
    sparse_json["args"] = json!([]);
    let samples = [full, empty, sparse]
        .into_iter()
        .map(|body| {
            (
                RawEventKind::MacosProcessExec,
                RawEventBody::MacosProcessExec(body),
            )
        })
        .collect();
    let fields = format!(
        "... on MacosProcessExecBody {{ action processId image signingId teamId platformBinary userId user commandLine args argsTruncated currentDirectory scriptPath tty cdhash sha256 quarantined previousProcessKey parentProcessKey parentProcessId parentImage parentCommandLine responsibleProcessKey responsibleImage endpoint {{ {HEADER_FIELDS} }} }}"
    );
    assert_eq!(
        projected_raw_bodies(samples, &fields).await,
        [full_json, empty_json, sparse_json]
    );
}

pub(super) fn macos_process_exit() -> raw_event::MacosProcessExit {
    raw_event::MacosProcessExit {
        action: "future-action".to_string(),
        process_id: Some(u32::MAX),
        image: Some("image-value".to_string()),
        signing_id: Some("signing_id-value".to_string()),
        team_id: Some("team_id-value".to_string()),
        platform_binary: Some(true),
        user_id: Some(u32::MAX),
        user: Some("user-value".to_string()),
        exit_code: Some(i32::MIN),
        signal: Some(i32::MIN),
        endpoint: header(1, 2),
    }
}

#[tokio::test]
async fn macos_process_exit_preserves_every_field_null_and_empty_value() {
    let full = macos_process_exit();
    let mut empty = full.clone();
    let mut sparse = full.clone();
    empty.action = String::new();
    empty.process_id = Some(0);
    empty.image = Some(String::new());
    empty.signing_id = Some(String::new());
    empty.team_id = Some(String::new());
    empty.platform_binary = Some(false);
    empty.user_id = Some(0);
    empty.user = Some(String::new());
    empty.exit_code = Some(0);
    empty.signal = Some(0);
    sparse.process_id = None;
    sparse.image = None;
    sparse.signing_id = None;
    sparse.team_id = None;
    sparse.platform_binary = None;
    sparse.user_id = None;
    sparse.user = None;
    sparse.exit_code = None;
    sparse.signal = None;
    let full_json = json!({
        "action": "future-action",
        "processId": u32::MAX.to_string(),
        "image": "image-value",
        "signingId": "signing_id-value",
        "teamId": "team_id-value",
        "platformBinary": true,
        "userId": u32::MAX.to_string(),
        "user": "user-value",
        "exitCode": i32::MIN,
        "signal": i32::MIN,
        "endpoint": header_json("00000000-0000-0000-0000-000000000001", 2),
    });
    let mut empty_json = full_json.clone();
    let mut sparse_json = full_json.clone();
    for field in ["action", "image", "signingId", "teamId", "user"] {
        empty_json[field] = json!("");
    }
    for field in ["processId", "userId"] {
        empty_json[field] = json!("0");
    }
    empty_json["platformBinary"] = json!(false);
    for field in ["exitCode", "signal"] {
        empty_json[field] = json!(0);
    }
    for field in [
        "processId",
        "image",
        "signingId",
        "teamId",
        "platformBinary",
        "userId",
        "user",
        "exitCode",
        "signal",
    ] {
        sparse_json[field] = json!(null);
    }
    let samples = [full, empty, sparse]
        .into_iter()
        .map(|body| {
            (
                RawEventKind::MacosProcessExit,
                RawEventBody::MacosProcessExit(body),
            )
        })
        .collect();
    let fields = format!(
        "... on MacosProcessExitBody {{ action processId image signingId teamId platformBinary userId user exitCode signal endpoint {{ {HEADER_FIELDS} }} }}"
    );
    assert_eq!(
        projected_raw_bodies(samples, &fields).await,
        [full_json, empty_json, sparse_json]
    );
}

pub(super) fn macos_file() -> raw_event::MacosFile {
    raw_event::MacosFile {
        action: "future-action".to_string(),
        process_id: Some(u32::MAX),
        image: Some("image-value".to_string()),
        signing_id: Some("signing_id-value".to_string()),
        team_id: Some("team_id-value".to_string()),
        platform_binary: Some(true),
        user_id: Some(u32::MAX),
        user: Some("user-value".to_string()),
        target_filename: Some("target_filename-value".to_string()),
        previous_filename: Some("previous_filename-value".to_string()),
        endpoint: header(1, 2),
    }
}

#[tokio::test]
async fn macos_file_preserves_every_field_null_and_empty_value() {
    let full = macos_file();
    let mut empty = full.clone();
    let mut sparse = full.clone();
    empty.action = String::new();
    empty.process_id = Some(0);
    empty.image = Some(String::new());
    empty.signing_id = Some(String::new());
    empty.team_id = Some(String::new());
    empty.platform_binary = Some(false);
    empty.user_id = Some(0);
    empty.user = Some(String::new());
    empty.target_filename = Some(String::new());
    empty.previous_filename = Some(String::new());
    sparse.process_id = None;
    sparse.image = None;
    sparse.signing_id = None;
    sparse.team_id = None;
    sparse.platform_binary = None;
    sparse.user_id = None;
    sparse.user = None;
    sparse.target_filename = None;
    sparse.previous_filename = None;
    let full_json = json!({
        "action": "future-action",
        "processId": u32::MAX.to_string(),
        "image": "image-value",
        "signingId": "signing_id-value",
        "teamId": "team_id-value",
        "platformBinary": true,
        "userId": u32::MAX.to_string(),
        "user": "user-value",
        "targetFilename": "target_filename-value",
        "previousFilename": "previous_filename-value",
        "endpoint": header_json("00000000-0000-0000-0000-000000000001", 2),
    });
    let mut empty_json = full_json.clone();
    let mut sparse_json = full_json.clone();
    for field in [
        "action",
        "image",
        "signingId",
        "teamId",
        "user",
        "targetFilename",
        "previousFilename",
    ] {
        empty_json[field] = json!("");
    }
    for field in ["processId", "userId"] {
        empty_json[field] = json!("0");
    }
    empty_json["platformBinary"] = json!(false);
    for field in [
        "processId",
        "image",
        "signingId",
        "teamId",
        "platformBinary",
        "userId",
        "user",
        "targetFilename",
        "previousFilename",
    ] {
        sparse_json[field] = json!(null);
    }
    let samples = [full, empty, sparse]
        .into_iter()
        .map(|body| (RawEventKind::MacosFile, RawEventBody::MacosFile(body)))
        .collect();
    let fields = format!(
        "... on MacosFileBody {{ action processId image signingId teamId platformBinary userId user targetFilename previousFilename endpoint {{ {HEADER_FIELDS} }} }}"
    );
    assert_eq!(
        projected_raw_bodies(samples, &fields).await,
        [full_json, empty_json, sparse_json]
    );
}

pub(super) fn macos_network() -> raw_event::MacosNetwork {
    raw_event::MacosNetwork {
        action: "future-action".to_string(),
        flow_id: "ABCDEF01-2345-6789-ABCD-EF0123456789".parse().unwrap(),
        process_id: Some(u32::MAX),
        image: Some("image-value".to_string()),
        signing_id: Some("signing_id-value".to_string()),
        team_id: Some("team_id-value".to_string()),
        platform_binary: Some(true),
        user_id: Some(u32::MAX),
        user: Some("user-value".to_string()),
        via_process_id: Some(u32::MAX),
        via_image: Some("via_image-value".to_string()),
        protocol: Some(u8::MAX),
        initiated: Some(true),
        local_ip: Some(addr("192.0.2.3")),
        local_port: Some(u16::MAX),
        remote_ip: Some(addr("2001:db8::4")),
        remote_port: Some(u16::MAX),
        remote_hostname: Some("remote_hostname-value".to_string()),
        dns_query: Some("dns_query-value".to_string()),
        dns_count: Some(u32::MAX),
        ended_at: Some(i64::MIN),
        bytes_in: Some(u64::MAX),
        bytes_out: Some(u64::MAX),
        endpoint: header(1, 2),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn macos_network_preserves_every_field_null_and_empty_value() {
    let full = macos_network();
    let mut empty = full.clone();
    let mut sparse = full.clone();
    empty.action = String::new();
    empty.process_id = Some(0);
    empty.image = Some(String::new());
    empty.signing_id = Some(String::new());
    empty.team_id = Some(String::new());
    empty.platform_binary = Some(false);
    empty.user_id = Some(0);
    empty.user = Some(String::new());
    empty.via_process_id = Some(0);
    empty.via_image = Some(String::new());
    empty.protocol = Some(0);
    empty.initiated = Some(false);
    empty.local_ip = Some(addr("2001:db8::3"));
    empty.local_port = Some(0);
    empty.remote_ip = Some(addr("192.0.2.4"));
    empty.remote_port = Some(0);
    empty.remote_hostname = Some(String::new());
    empty.dns_query = Some(String::new());
    empty.dns_count = Some(0);
    empty.ended_at = Some(0);
    empty.bytes_in = Some(0);
    empty.bytes_out = Some(0);
    sparse.process_id = None;
    sparse.image = None;
    sparse.signing_id = None;
    sparse.team_id = None;
    sparse.platform_binary = None;
    sparse.user_id = None;
    sparse.user = None;
    sparse.via_process_id = None;
    sparse.via_image = None;
    sparse.protocol = None;
    sparse.initiated = None;
    sparse.local_ip = None;
    sparse.local_port = None;
    sparse.remote_ip = None;
    sparse.remote_port = None;
    sparse.remote_hostname = None;
    sparse.dns_query = None;
    sparse.dns_count = None;
    sparse.ended_at = None;
    sparse.bytes_in = None;
    sparse.bytes_out = None;
    let full_json = json!({
        "action": "future-action",
        "flowId": "abcdef01-2345-6789-abcd-ef0123456789",
        "processId": u32::MAX.to_string(),
        "image": "image-value",
        "signingId": "signing_id-value",
        "teamId": "team_id-value",
        "platformBinary": true,
        "userId": u32::MAX.to_string(),
        "user": "user-value",
        "viaProcessId": u32::MAX.to_string(),
        "viaImage": "via_image-value",
        "protocol": u8::MAX,
        "initiated": true,
        "localIp": "192.0.2.3",
        "localPort": u16::MAX,
        "remoteIp": "2001:db8::4",
        "remotePort": u16::MAX,
        "remoteHostname": "remote_hostname-value",
        "dnsQuery": "dns_query-value",
        "dnsCount": u32::MAX.to_string(),
        "endedAt": i64::MIN.to_string(),
        "bytesIn": u64::MAX.to_string(),
        "bytesOut": u64::MAX.to_string(),
        "endpoint": header_json("00000000-0000-0000-0000-000000000001", 2),
    });
    let mut empty_json = full_json.clone();
    let mut sparse_json = full_json.clone();
    for field in [
        "action",
        "image",
        "signingId",
        "teamId",
        "user",
        "viaImage",
        "remoteHostname",
        "dnsQuery",
    ] {
        empty_json[field] = json!("");
    }
    for field in [
        "processId",
        "userId",
        "viaProcessId",
        "dnsCount",
        "endedAt",
        "bytesIn",
        "bytesOut",
    ] {
        empty_json[field] = json!("0");
    }
    for field in ["platformBinary", "initiated"] {
        empty_json[field] = json!(false);
    }
    for field in ["protocol", "localPort", "remotePort"] {
        empty_json[field] = json!(0);
    }
    empty_json["localIp"] = json!("2001:db8::3");
    empty_json["remoteIp"] = json!("192.0.2.4");
    for field in [
        "processId",
        "image",
        "signingId",
        "teamId",
        "platformBinary",
        "userId",
        "user",
        "viaProcessId",
        "viaImage",
        "protocol",
        "initiated",
        "localIp",
        "localPort",
        "remoteIp",
        "remotePort",
        "remoteHostname",
        "dnsQuery",
        "dnsCount",
        "endedAt",
        "bytesIn",
        "bytesOut",
    ] {
        sparse_json[field] = json!(null);
    }
    let samples = [full, empty, sparse]
        .into_iter()
        .map(|body| (RawEventKind::MacosNetwork, RawEventBody::MacosNetwork(body)))
        .collect();
    let fields = format!(
        "... on MacosNetworkBody {{ action flowId processId image signingId teamId platformBinary userId user viaProcessId viaImage protocol initiated localIp localPort remoteIp remotePort remoteHostname dnsQuery dnsCount endedAt bytesIn bytesOut endpoint {{ {HEADER_FIELDS} }} }}"
    );
    assert_eq!(
        projected_raw_bodies(samples, &fields).await,
        [full_json, empty_json, sparse_json]
    );
}

pub(super) fn macos_event() -> raw_event::MacosEvent {
    raw_event::MacosEvent {
        senta_kind: u16::MAX,
        event: "future-event".to_string(),
        process_id: Some(u32::MAX),
        image: Some("image-value".to_string()),
        signing_id: Some("signing_id-value".to_string()),
        team_id: Some("team_id-value".to_string()),
        platform_binary: Some(true),
        user_id: Some(u32::MAX),
        user: Some("user-value".to_string()),
        submitter_image: Some("submitter_image-value".to_string()),
        fields: vec![
            log_field("repeat", text("first")),
            log_field("bytes", raw_event::LogValue::Bytes(vec![0, 0xab, 0xff])),
            log_field("repeat", text("last")),
        ],
        endpoint: header(1, 2),
    }
}

#[tokio::test]
async fn macos_event_preserves_every_field_null_and_empty_value() {
    let full = macos_event();
    let mut empty = full.clone();
    let mut sparse = full.clone();
    empty.senta_kind = 0;
    empty.event = String::new();
    empty.process_id = Some(0);
    empty.image = Some(String::new());
    empty.signing_id = Some(String::new());
    empty.team_id = Some(String::new());
    empty.platform_binary = Some(false);
    empty.user_id = Some(0);
    empty.user = Some(String::new());
    empty.submitter_image = Some(String::new());
    empty.fields = Vec::new();
    sparse.process_id = None;
    sparse.image = None;
    sparse.signing_id = None;
    sparse.team_id = None;
    sparse.platform_binary = None;
    sparse.user_id = None;
    sparse.user = None;
    sparse.submitter_image = None;
    sparse.fields = Vec::new();
    let full_json = json!({
        "sentaKind": u16::MAX,
        "event": "future-event",
        "processId": u32::MAX.to_string(),
        "image": "image-value",
        "signingId": "signing_id-value",
        "teamId": "team_id-value",
        "platformBinary": true,
        "userId": u32::MAX.to_string(),
        "user": "user-value",
        "submitterImage": "submitter_image-value",
        "fields": [{"name": "repeat", "value": "first", "valueIsBytes": false}, {"name": "bytes", "value": "00abff", "valueIsBytes": true}, {"name": "repeat", "value": "last", "valueIsBytes": false}],
        "endpoint": header_json("00000000-0000-0000-0000-000000000001", 2),
    });
    let mut empty_json = full_json.clone();
    let mut sparse_json = full_json.clone();
    empty_json["sentaKind"] = json!(0);
    for field in [
        "event",
        "image",
        "signingId",
        "teamId",
        "user",
        "submitterImage",
    ] {
        empty_json[field] = json!("");
    }
    for field in ["processId", "userId"] {
        empty_json[field] = json!("0");
    }
    empty_json["platformBinary"] = json!(false);
    empty_json["fields"] = json!([]);
    for field in [
        "processId",
        "image",
        "signingId",
        "teamId",
        "platformBinary",
        "userId",
        "user",
        "submitterImage",
    ] {
        sparse_json[field] = json!(null);
    }
    sparse_json["fields"] = json!([]);
    let samples = [full, empty, sparse]
        .into_iter()
        .map(|body| (RawEventKind::MacosEvent, RawEventBody::MacosEvent(body)))
        .collect();
    let fields = format!(
        "... on MacosEventBody {{ sentaKind event processId image signingId teamId platformBinary userId user submitterImage fields {{ name value valueIsBytes }} endpoint {{ {HEADER_FIELDS} }} }}"
    );
    assert_eq!(
        projected_raw_bodies(samples, &fields).await,
        [full_json, empty_json, sparse_json]
    );
}

/// Text conditions reach the stored macOS bodies through the public filter.
#[tokio::test]
async fn macos_text_filters_use_host_headers_and_process_users() {
    let schema = TestSchema::new().await;
    macro_rules! samples {
        ($(($kind:ident, $body:ident)),* $(,)?) => {
            vec![$({
                let mut body = $body();
                body.user = Some(r"CORP\JÜRGEN".to_string());
                (RawEventKind::$kind, RawEventBody::$kind(body))
            }),*]
        };
    }
    let samples = samples![
        (MacosProcessExec, macos_process_exec),
        (MacosProcessExit, macos_process_exit),
        (MacosFile, macos_file),
        (MacosNetwork, macos_network),
        (MacosEvent, macos_event),
    ];
    {
        let store = schema.store();
        for (second, (kind, body)) in samples.into_iter().enumerate() {
            store
                .events()
                .put_event(&raw_event(
                    at(i64::try_from(second).unwrap()),
                    "sensor1",
                    kind,
                    body,
                    Detail::TorExitNode,
                ))
                .unwrap();
        }
    }
    for (filter, count) in [
        (r#"keywords: ["IMAGE-VALUE"]"#, 5),
        (r#"keywords: ["PC-1"]"#, 5),
        (r#"hostnames: ["PC-1"]"#, 5),
        (r#"userNames: ["jürgen"]"#, 5),
        (r#"userNames: ["corp\\jürgen"]"#, 5),
        (r#"userNames: ["CORP"]"#, 0),
        (r#"userNames: ["jür"]"#, 0),
        (r#"userNames: [" jürgen"]"#, 0),
        (r#"keywords: ["secret"]"#, 0),
        (
            r#"keywords: ["first", "last", "00abff", "0001ab", "0002cd", "0003ef"]"#,
            0,
        ),
        (r#"keywords: ["18446744073709551615"]"#, 0),
        (r#"keywords: ["abcdef01-2345-6789-abcd-ef0123456789"]"#, 0),
        (r#"keywords: ["192.0.2.3", "2001:db8::4"]"#, 0),
        (r#"keywords: ["remote_hostname-value"]"#, 1),
        (r#"keywords: ["dns_query-value"]"#, 1),
        (
            r#"hostnames: ["remote_hostname-value", "dns_query-value"]"#,
            0,
        ),
        (r#"keywords: ["repeat"]"#, 1),
        (r#"userNames: ["first", "last", "repeat"]"#, 0),
        (
            r#"keywords: ["REMOTE_HOSTNAME"], hostnames: ["pc-1"], userNames: ["JÜRGEN"]"#,
            1,
        ),
    ] {
        let result = data(
            &schema,
            &format!("{{ eventList(filter: {{ {filter} }}) {{ edges {{ cursor }} }} }}"),
        )
        .await;
        assert_eq!(
            result["eventList"]["edges"].as_array().unwrap().len(),
            count,
            "{filter}"
        );
    }
}
