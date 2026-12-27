//! Tests every text field of every raw event body.
//!
//! [`Sampler`] builds a body in which each string is different and records the
//! path of its field, so the tests need no list of the fields: a field
//! review-protocol adds shows up in them by itself.

use std::collections::BTreeSet;

use jiff::Timestamp;
use review_protocol::types::{Detail, EndpointRole, PrimarySubject, RawEventKind, ThreatRole};
use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, SeqAccess, VariantAccess, Visitor,
    value::{Error, U32Deserializer},
};

use super::*;
use crate::graphql::event_test_support::{conn_body, raw_event, related, subject_event};

/// The number of elements of each sequence, enough for one of every variant
/// of `DnsRecordData`.
const SEQUENCE_LEN: usize = 8;

/// A string of a sampled body.
#[derive(Debug)]
struct Sample {
    /// The names of the records and fields that lead to the string, such as
    /// `["Http.host"]`.
    path: Vec<String>,
    value: String,
}

impl Sample {
    /// Returns the innermost record and field.
    fn field(&self) -> &str {
        self.path.last().expect("a string is in a record")
    }
}

/// A deserializer that gives every option a value, every sequence
/// [`SEQUENCE_LEN`] elements and every string a text of its own. An enum
/// takes its variants in turn, except for `EndpointVerdictRecord`, whose
/// variant is `record`.
struct Sampler {
    record: usize,
    path: Vec<String>,
    samples: Vec<Sample>,
    dns_variants: usize,
}

impl Sampler {
    fn text(&mut self) -> String {
        // Upper case, so that a match shows the field is folded; the
        // delimiters keep a value from being a part of another.
        let value = format!("<VALUE {}>", self.samples.len());
        self.samples.push(Sample {
            path: self.path.clone(),
            value: value.clone(),
        });
        value
    }
}

macro_rules! numbers {
    ($($method:ident => $visit:ident($($value:expr)?)),* $(,)?) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            visitor.$visit($($value)?)
        })*
    };
}

impl<'de> Deserializer<'de> for &mut Sampler {
    type Error = Error;

    numbers! {
        deserialize_bool => visit_bool(true),
        deserialize_i8 => visit_i8(1),
        deserialize_i16 => visit_i16(1),
        deserialize_i32 => visit_i32(1),
        deserialize_i64 => visit_i64(1),
        deserialize_i128 => visit_i128(1),
        deserialize_u8 => visit_u8(1),
        deserialize_u16 => visit_u16(1),
        deserialize_u32 => visit_u32(1),
        deserialize_u64 => visit_u64(1),
        deserialize_u128 => visit_u128(1),
        deserialize_f32 => visit_f32(1.0),
        deserialize_f64 => visit_f64(1.0),
        deserialize_char => visit_char('a'),
        deserialize_unit => visit_unit(),
        // A UUID.
        deserialize_bytes => visit_bytes(&[1; 16]),
        deserialize_byte_buf => visit_bytes(&[1; 16]),
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        unimplemented!("a raw event body is not self-describing")
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        unimplemented!("a raw event body is not self-describing")
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        unimplemented!("a raw event body is read by position")
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_string(self.text())
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_string(self.text())
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_tuple(SEQUENCE_LEN, visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_seq(Elements { sampler: self, len })
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
        unimplemented!("a raw event body has no map")
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_seq(Fields {
            sampler: self,
            name,
            remaining: fields.iter(),
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let index = match name {
            "EndpointVerdictRecord" => self.record,
            "DnsRecordData" => {
                self.dns_variants += 1;
                (self.dns_variants - 1) % variants.len()
            }
            "IpAddr" | "LogValue" => 0,
            // The last variant is the one that holds a string, `Other`.
            _ => variants.len() - 1,
        };
        visitor.visit_enum(Variant {
            sampler: self,
            name: variants[index],
            index,
        })
    }
}

struct Elements<'a> {
    sampler: &'a mut Sampler,
    len: usize,
}

impl<'de> SeqAccess<'de> for Elements<'_> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        if self.len == 0 {
            return Ok(None);
        }
        self.len -= 1;
        seed.deserialize(&mut *self.sampler).map(Some)
    }
}

struct Fields<'a> {
    sampler: &'a mut Sampler,
    name: &'static str,
    remaining: std::slice::Iter<'static, &'static str>,
}

impl<'de> SeqAccess<'de> for Fields<'_> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let Some(field) = self.remaining.next() else {
            return Ok(None);
        };
        self.sampler.path.push(format!("{}.{field}", self.name));
        let value = seed.deserialize(&mut *self.sampler);
        self.sampler.path.pop();
        value.map(Some)
    }
}

struct Variant<'a> {
    sampler: &'a mut Sampler,
    name: &'static str,
    index: usize,
}

impl<'de, 'a> EnumAccess<'de> for Variant<'a> {
    type Error = Error;
    type Variant = Variant<'a>;

    fn variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<(T::Value, Self), Error> {
        let index = u32::try_from(self.index).expect("few variants");
        let value = seed.deserialize(U32Deserializer::new(index))?;
        Ok((value, self))
    }
}

impl<'de> VariantAccess<'de> for Variant<'_> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        seed.deserialize(self.sampler)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        self.sampler.deserialize_tuple(len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.sampler.deserialize_struct(self.name, fields, visitor)
    }
}

/// Returns a sampled body with its strings; `record` is the variant of the
/// evidence record of an `EndpointVerdict`.
fn sampled<T: DeserializeOwned>(record: usize) -> (T, Vec<Sample>) {
    let mut sampler = Sampler {
        record,
        path: Vec::new(),
        samples: Vec::new(),
        dns_variants: 0,
    };
    let body = T::deserialize(&mut sampler).expect("a body can be sampled");
    (body, sampler.samples)
}

/// The number of variants of `EndpointVerdictRecord`.
const RECORDS: usize = 26;

/// Returns an event about a sampled body of every raw event kind, and about a
/// verdict with every kind of evidence record, each with its strings.
fn events() -> Vec<(DetectionEvent, Vec<Sample>)> {
    macro_rules! bodies {
        ($($kind:ident),* $(,)?) => {
            vec![$({
                let (body, samples) = sampled(0);
                (RawEventKind::$kind, RawEventBody::$kind(body), samples)
            }),*]
        };
    }
    let mut bodies = bodies![
        Conn,
        Dns,
        Http,
        Rdp,
        Smtp,
        Ntlm,
        Kerberos,
        Ssh,
        DceRpc,
        Ftp,
        Mqtt,
        Ldap,
        Tls,
        Smb,
        Nfs,
        Bootp,
        Dhcp,
        Radius,
        MalformedDns,
        Icmp,
        ProcessCreate,
        FileCreateTime,
        NetworkConnect,
        ProcessTerminate,
        ImageLoad,
        FileCreate,
        RegistryValueSet,
        RegistryKeyRename,
        FileCreateStreamHash,
        PipeEvent,
        DnsQuery,
        FileDelete,
        ProcessTamper,
        FileDeleteDetected,
        Netflow5,
        Netflow9,
        DriverLoad,
        CreateRemoteThread,
        RawAccessRead,
        ProcessAccess,
        RegistryObjectAddDel,
        WindowsEventLog,
        Journald,
        Auditd,
        Arp,
        SysmonServiceStateChange,
        SysmonConfigChange,
        SysmonError,
        Amsi,
        Etw,
        MacosProcessExec,
        MacosProcessExit,
        MacosFile,
        MacosNetwork,
        MacosEvent,
    ];
    assert_eq!(bodies.len(), 55);
    for record in 0..RECORDS {
        let (body, samples) = sampled(record);
        bodies.push((
            RawEventKind::EndpointVerdict,
            RawEventBody::EndpointVerdict(body),
            samples,
        ));
    }
    bodies
        .into_iter()
        .map(|(kind, body, samples)| {
            (
                raw_event(
                    Timestamp::UNIX_EPOCH,
                    "sensor1",
                    kind,
                    body,
                    Detail::NonBrowser,
                ),
                samples,
            )
        })
        .collect()
}

/// The fields review-protocol prints as `<redacted>` that hold a string.
const CREDENTIALS: [&str; 19] = [
    "MacosProcessExec.command_line",
    "MacosProcessExec.args",
    "MacosProcessExec.parent_command_line",
    "Http.uri",
    "Http.referer",
    "Http.password",
    "Http.cookie",
    "Ftp.password",
    "Ldap.argument",
    "ProcessCreate.command_line",
    "ProcessCreate.parent_command_line",
    "RegistryValueSet.details",
    "FileCreateStreamHash.contents",
    "Amsi.content_name",
    "Amsi.content_text",
    "WindowsEventLog.user_data_xml",
    "EventData.value",
    "LogField.value",
    // Not a string, but listed so that a change of its type is noticed.
    "Http.body",
];

/// The fields of an enum type that can hold an `Other` string.
const ENUMS: [&str; 5] = [
    "EndpointVerdict.reason",
    "EndpointVerdict.action",
    "EndpointHeader.net_state_source",
    "EndpointHeader.os_family",
    "EndpointHeader.collection_mode",
];

/// The text field of the capture origin, which no condition looks at.
const CAPTURE_ORIGIN: &str = "CaptureOrigin.input_port";

fn lower(sample: &Sample) -> Vec<String> {
    vec![sample.value.to_lowercase()]
}

#[test]
fn keywords_search_every_text_field_except_credentials_enums_and_the_capture_origin() {
    let mut not_found = BTreeSet::new();
    let mut found = BTreeSet::new();
    for (event, samples) in events() {
        for sample in &samples {
            let conditions = TextConditions::new(Some(&lower(sample)), None, None).unwrap();
            let field = sample.field();
            let excluded =
                CREDENTIALS.contains(&field) || ENUMS.contains(&field) || field == CAPTURE_ORIGIN;
            assert_eq!(conditions.matches(&event), !excluded, "{:?}", sample.path);
            if excluded {
                not_found.insert(field.to_string());
            } else {
                found.insert(field.to_string());
            }
        }
    }
    let excluded: BTreeSet<_> = CREDENTIALS
        .iter()
        .chain(&ENUMS)
        .chain([&CAPTURE_ORIGIN])
        .filter(|field| **field != "Http.body")
        .map(ToString::to_string)
        .collect();
    assert_eq!(not_found, excluded);
    // Nested records, the endpoint header and DNS record data are sampled.
    for field in [
        "Conn.service",
        "FtpCommand.file",
        "FtpCommand.file_sha256",
        "FtpCommand.user",
        "Http.file_sha256",
        "Smb.domain",
        "Smb.new_file_name",
        "Smb.user",
        "Smtp.message_sha256",
        "Tls.ja4",
        "AuditRecord.record_type",
        "EventData.name",
        "LogField.name",
        "EndpointHeader.os_version",
        "EndpointVerdictRule.title",
        "DroppedVerdicts.source",
        "DnsResourceRecord.data",
        "Mx.exchange",
        "Srv.target",
        "Soa.mname",
        "Soa.rname",
    ] {
        assert!(found.contains(field), "{field}");
    }
}

/// The capture origin tells where the traffic was captured, not what it held.
#[test]
fn keywords_select_no_network_body_by_its_input_port_alone() {
    let mut bodies = 0;
    for (event, samples) in events() {
        for sample in samples.iter().filter(|it| it.field() == CAPTURE_ORIGIN) {
            let conditions = TextConditions::new(Some(&lower(sample)), None, None).unwrap();
            assert!(!conditions.matches(&event), "{:?}", sample.path);
            bodies += 1;
        }
    }
    assert_eq!(bodies, 21);
}

/// The names of the Sysmon records that have a `user`.
const SYSMON_USERS: [&str; 16] = [
    "ProcessCreate.user",
    "FileCreateTime.user",
    "NetworkConnect.user",
    "ProcessTerminate.user",
    "ImageLoad.user",
    "FileCreate.user",
    "RegistryValueSet.user",
    "RegistryKeyRename.user",
    "FileCreateStreamHash.user",
    "PipeEvent.user",
    "DnsQuery.user",
    "FileDelete.user",
    "ProcessTamper.user",
    "FileDeleteDetected.user",
    "RawAccessRead.user",
    "RegistryObjectAddDel.user",
];

#[test]
fn macos_without_a_user_still_matches_its_endpoint_hostname() {
    let mut checked = 0;
    for (mut event, samples) in events() {
        let Target::RawEvent { body, .. } = &mut event.target else {
            unreachable!("sampled events have raw bodies");
        };
        let user = match body {
            RawEventBody::MacosProcessExec(body) => &mut body.user,
            RawEventBody::MacosProcessExit(body) => &mut body.user,
            RawEventBody::MacosFile(body) => &mut body.user,
            RawEventBody::MacosNetwork(body) => &mut body.user,
            RawEventBody::MacosEvent(body) => &mut body.user,
            _ => continue,
        };
        let removed_user = [user.take().expect("sampled optional users are present")];
        let hostname = lower(
            samples
                .iter()
                .find(|sample| sample.field() == "EndpointHeader.hostname")
                .expect("macOS bodies have an endpoint hostname"),
        );
        assert!(
            TextConditions::new(Some(&hostname), Some(&hostname), None)
                .unwrap()
                .matches(&event)
        );
        assert!(
            !TextConditions::new(Some(&removed_user), None, None)
                .unwrap()
                .matches(&event)
        );
        assert!(
            !TextConditions::new(None, None, Some(&removed_user))
                .unwrap()
                .matches(&event)
        );
        checked += 1;
    }
    assert_eq!(checked, 5);
}

#[test]
fn hostnames_and_user_names_look_at_their_fields_and_no_other() {
    let mut hosts = BTreeSet::new();
    let mut users = BTreeSet::new();
    let mut evidence_users = BTreeSet::new();
    for (event, samples) in events() {
        for sample in &samples {
            let value = lower(sample);
            let field = sample.field().to_string();
            let in_evidence = sample.path[0] == "EndpointVerdict.record";
            let hostnames = TextConditions::new(None, Some(&value), None).unwrap();
            if hostnames.matches(&event) {
                // The header of the event itself, not of its evidence.
                assert!(!in_evidence, "{:?}", sample.path);
                hosts.insert(field.clone());
            } else {
                assert!(
                    field != "EndpointHeader.hostname" || in_evidence,
                    "{:?}",
                    sample.path
                );
            }
            let user_names = TextConditions::new(None, None, Some(&value)).unwrap();
            if user_names.matches(&event) {
                if in_evidence {
                    evidence_users.insert(field);
                } else {
                    users.insert(field);
                }
            }
        }
    }
    let set =
        |fields: &[&str]| -> BTreeSet<String> { fields.iter().map(ToString::to_string).collect() };
    assert_eq!(
        hosts,
        set(&["Http.host", "Ntlm.hostname", "EndpointHeader.hostname"])
    );
    let mut expected = set(&SYSMON_USERS);
    assert_eq!(evidence_users, expected);
    expected.extend(set(&["Http.username", "Ntlm.username", "Ftp.user"]));
    expected.extend(set(&[
        "MacosProcessExec.user",
        "MacosProcessExit.user",
        "MacosFile.user",
        "MacosNetwork.user",
        "MacosEvent.user",
    ]));
    assert_eq!(users, expected);
}

fn values(values: &[&str]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

/// Returns an event about an HTTP request to `host` by `username`.
fn http(host: &str, username: &str) -> DetectionEvent {
    let (mut body, _) = sampled::<raw_event::Http>(0);
    body.host = host.to_string();
    body.username = username.to_string();
    raw_event(
        Timestamp::UNIX_EPOCH,
        "sensor1",
        RawEventKind::Http,
        RawEventBody::Http(body),
        Detail::NonBrowser,
    )
}

#[test]
fn an_http_host_also_matches_without_its_port() {
    let matches = |host: &str, value: &str| {
        TextConditions::new(None, Some(&values(&[value])), None)
            .unwrap()
            .matches(&http(host, ""))
    };
    assert!(matches("Example.com:8080", "example.com"));
    assert!(matches("example.com:8080", "EXAMPLE.com:8080"));
    assert!(matches("[2001:db8::1]:443", "[2001:db8::1]"));
    assert!(matches("2001:db8::1", "2001:db8::1"));
    assert!(!matches("2001:db8::1", "2001:db8:"));
    assert!(!matches("example.com", "example.com:80"));
    assert!(!matches("example.com:http", "example.com"));
    assert!(!matches("example.com:", "example.com"));
    assert!(!matches("www.example.com", "example.com"));
    assert!(!matches("", ""));
    assert!(!matches(":80", ""));
}

#[test]
fn a_user_name_matches_without_its_domain() {
    let matches = |user: &str, value: &str| {
        TextConditions::new(None, None, Some(&values(&[value])))
            .unwrap()
            .matches(&http("", user))
    };
    assert!(matches(r"CORP\alice", "alice"));
    assert!(matches(r"CORP\alice", r"corp\ALICE"));
    assert!(matches(r"FOREST\CORP\alice", "alice"));
    assert!(!matches(r"FOREST\CORP\alice", r"CORP\alice"));
    assert!(!matches(r"CORP\alice", "CORP"));
    assert!(!matches("alice", r"CORP\alice"));
    assert!(!matches("alice", "ali"));
    assert!(!matches("alice", " alice"));
    assert!(!matches(r"CORP\", ""));
    assert!(!matches("", ""));
}

#[test]
fn case_is_ignored_for_every_letter() {
    let keyword = |text: &str, value: &str| {
        TextConditions::new(Some(&values(&[value])), None, None)
            .unwrap()
            .matches(&http("", text))
    };
    for (one, other) in [
        ("ALICE", "alice"),
        ("JÜRGEN", "jürgen"),
        ("ИВАН", "иван"),
        ("ΟΔΥΣΣΕΥΣ", "Οδυσσευς"),
        ("STRAẞE", "straße"),
        ("STRASSE", "straße"),
    ] {
        assert_eq!(fold(one), fold(other));
        assert!(keyword(one, other), "{one} {other}");
        assert!(keyword(other, one), "{other} {one}");
    }
    // A sigma at the end of a keyword is found inside a word.
    assert!(keyword("ΟΔΥΣΣΕΥΣ", "ΟΔΥΣ"));
    assert!(!keyword("jurgen", "jürgen"));
    assert!(!keyword("김철수", "김영희"));
}

#[test]
fn an_event_about_a_subject_never_matches() {
    let ip = "192.0.2.1".parse().unwrap();
    let subject = subject_event(
        Timestamp::UNIX_EPOCH,
        Some("sensor1"),
        PrimarySubject::Host {
            ip,
            role: ThreatRole::Actor,
        },
        vec![related("192.0.2.2", EndpointRole::Source)],
        Detail::LockyRansomware,
    );
    let list = values(&["sensor1", "192.0.2.1", ""]);
    for conditions in [
        TextConditions::new(Some(&list), None, None),
        TextConditions::new(None, Some(&list), None),
        TextConditions::new(None, None, Some(&list)),
    ] {
        assert!(!conditions.unwrap().matches(&subject));
    }
}

#[test]
fn a_body_without_a_host_or_user_name_meets_no_such_condition() {
    let ip = "192.0.2.1".parse().unwrap();
    let conn = raw_event(
        Timestamp::UNIX_EPOCH,
        "sensor1",
        RawEventKind::Conn,
        RawEventBody::Conn(conn_body(ip, ip)),
        Detail::NonBrowser,
    );
    let http = values(&["http"]);
    assert!(
        TextConditions::new(Some(&http), None, None)
            .unwrap()
            .matches(&conn)
    );
    for conditions in [
        TextConditions::new(None, Some(&http), None),
        TextConditions::new(None, None, Some(&http)),
        TextConditions::new(Some(&http), Some(&http), None),
    ] {
        assert!(!conditions.unwrap().matches(&conn));
    }
    assert!(TextConditions::new(None, None, None).is_none());
}

#[test]
fn macos_events_without_a_user_still_search_other_fields() {
    for (mut event, _) in events() {
        let Target::RawEvent { body, .. } = &mut event.target else {
            continue;
        };
        let (user, endpoint) = match body {
            RawEventBody::MacosProcessExec(body) => (&mut body.user, &body.endpoint),
            RawEventBody::MacosProcessExit(body) => (&mut body.user, &body.endpoint),
            RawEventBody::MacosFile(body) => (&mut body.user, &body.endpoint),
            RawEventBody::MacosNetwork(body) => (&mut body.user, &body.endpoint),
            RawEventBody::MacosEvent(body) => (&mut body.user, &body.endpoint),
            _ => continue,
        };
        let old_user = user.take().unwrap();
        let hostname = [endpoint.hostname.clone()];
        assert!(
            TextConditions::new(Some(&hostname), Some(&hostname), None)
                .unwrap()
                .matches(&event)
        );
        assert!(
            !TextConditions::new(None, None, Some(&[old_user]))
                .unwrap()
                .matches(&event)
        );
    }
}
