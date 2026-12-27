//! The conditions of the event filter on the text of a raw event body:
//! `keywords`, `hostnames` and `userNames`.
//!
//! [`Texts`] walks the text fields of a body. Each implementation names every
//! field of its record without `..`, so a field added to review-protocol does
//! not compile here until someone decides whether it is searched. A field
//! that can carry a credential, one review-protocol prints as `<redacted>`,
//! is marked `credential` and is never visited: a client may hide its value
//! from its users, and a substring search would let them recover it piece by
//! piece. The capture origin of a network body is not visited either: it tells
//! where the traffic was captured, not what it held.

use std::borrow::Cow;

use review_protocol::types::{DetectionEvent, RawEventBody, Target, raw_event};

/// The text conditions of an event filter, with every value case-folded. A
/// condition that is `None` was not given.
pub(super) struct TextConditions {
    keywords: Option<Vec<String>>,
    hostnames: Option<Vec<String>>,
    user_names: Option<Vec<String>>,
}

impl TextConditions {
    /// Creates the conditions on the given lists, or returns `None` when no
    /// list is given.
    pub(super) fn new(
        keywords: Option<&[String]>,
        hostnames: Option<&[String]>,
        user_names: Option<&[String]>,
    ) -> Option<Self> {
        if keywords.is_none() && hostnames.is_none() && user_names.is_none() {
            return None;
        }
        Some(Self {
            keywords: keywords.map(fold_values),
            hostnames: hostnames.map(fold_values),
            user_names: user_names.map(fold_values),
        })
    }

    /// Returns whether the raw event body of `event` meets every condition
    /// given. An event about a subject has no body and meets none.
    pub(super) fn matches(&self, event: &DetectionEvent) -> bool {
        let Target::RawEvent { body, .. } = &event.target else {
            return false;
        };

        // A condition that was not given is met from the start.
        let mut keyword_met = self.keywords.is_none();
        let mut hostname_met = self.hostnames.is_none();
        let mut user_name_met = self.user_names.is_none();
        let keywords = self.keywords.as_deref().unwrap_or_default();
        let hostnames = self.hostnames.as_deref().unwrap_or_default();
        let user_names = self.user_names.as_deref().unwrap_or_default();

        body.visit(&mut |text| {
            let is_host = matches!(text, Text::HttpHost(_) | Text::Hostname(_));
            let is_user = matches!(text, Text::UserName(_));
            if keyword_met && (hostname_met || !is_host) && (user_name_met || !is_user) {
                return;
            }
            let folded = fold(text.as_str());
            keyword_met = keyword_met || keywords.iter().any(|value| folded.contains(value));
            if is_host && !hostname_met {
                let without_port = match text {
                    Text::HttpHost(_) => without_port(&folded),
                    _ => None,
                };
                hostname_met = hostnames
                    .iter()
                    .any(|value| *value == folded || Some(value.as_str()) == without_port);
            }
            if is_user && !user_name_met {
                let account = folded.rsplit_once('\\').map(|(_, account)| account);
                // An account name holds no backslash, so a value with one
                // equals only the whole name.
                user_name_met = user_names
                    .iter()
                    .any(|value| *value == folded || Some(value.as_str()) == account);
            }
        });

        keyword_met && hostname_met && user_name_met
    }
}

/// Folds the case of `values`, leaving out empty ones, which match nothing.
fn fold_values(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|value| !value.is_empty())
        .map(|value| fold(value).into_owned())
        .collect()
}

/// Returns `text` with its case folded, so that two strings that differ only
/// in case become equal.
///
/// Each character is folded on its own, unlike in `str::to_lowercase`, whose
/// result for a sigma depends on the characters around it and would hide a
/// keyword inside a longer word. The way through the uppercase form maps
/// characters that share one, such as `ς` and `σ`, or `ß` and `ss`, to the
/// same text.
fn fold(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(text.to_ascii_lowercase())
        } else {
            Cow::Borrowed(text)
        };
    }
    text.chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// Returns an HTTP `host` without its trailing `:` and port number, or `None`
/// when it has none. The last group of an IPv6 address without brackets is
/// not a port number.
fn without_port(host: &str) -> Option<&str> {
    let (name, port) = host.rsplit_once(':')?;
    let is_port = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
    (is_port && (!name.contains(':') || name.ends_with(']'))).then_some(name)
}

/// A text field of a raw event body, by the conditions that look at it.
/// `keywords` looks at all of them.
#[derive(Clone, Copy)]
enum Text<'a> {
    /// The `host` of an HTTP request, which may end in a port number.
    HttpHost(&'a str),
    /// Another field `hostnames` looks at.
    Hostname(&'a str),
    /// A field `userNames` looks at.
    UserName(&'a str),
    /// A field only `keywords` looks at.
    Other(&'a str),
}

impl<'a> Text<'a> {
    fn as_str(self) -> &'a str {
        match self {
            Self::HttpHost(text)
            | Self::Hostname(text)
            | Self::UserName(text)
            | Self::Other(text) => text,
        }
    }
}

type Visitor<'v> = &'v mut dyn FnMut(Text<'_>);

/// A part of a raw event body that can hold text to search.
trait Texts {
    /// Calls `visit` with each text field that may be searched.
    fn visit(&self, visit: Visitor<'_>);
}

impl Texts for String {
    fn visit(&self, visit: Visitor<'_>) {
        visit(Text::Other(self));
    }
}

impl<T: Texts> Texts for Option<T> {
    fn visit(&self, visit: Visitor<'_>) {
        if let Some(value) = self {
            value.visit(visit);
        }
    }
}

impl<T: Texts> Texts for Vec<T> {
    fn visit(&self, visit: Visitor<'_>) {
        for value in self {
            value.visit(visit);
        }
    }
}

impl Texts for raw_event::DnsRecordData {
    fn visit(&self, visit: Visitor<'_>) {
        match self {
            Self::Address(_) | Self::Txt(_) | Self::Raw(_) => {}
            Self::Name(text) | Self::Text(text) => text.visit(visit),
            Self::Mx {
                preference: _,
                exchange,
            } => exchange.visit(visit),
            Self::Srv {
                priority: _,
                weight: _,
                port: _,
                target,
            } => target.visit(visit),
            Self::Soa {
                mname,
                rname,
                serial: _,
                refresh: _,
                retry: _,
                expire: _,
                minimum: _,
            } => {
                mname.visit(visit);
                rname.visit(visit);
            }
        }
    }
}

impl Texts for RawEventBody {
    fn visit(&self, visit: Visitor<'_>) {
        match self {
            Self::Conn(body) => body.visit(visit),
            Self::Dns(body) => body.visit(visit),
            Self::Http(body) => body.visit(visit),
            Self::Rdp(body) => body.visit(visit),
            Self::Smtp(body) => body.visit(visit),
            Self::Ntlm(body) => body.visit(visit),
            Self::Kerberos(body) => body.visit(visit),
            Self::Ssh(body) => body.visit(visit),
            Self::DceRpc(body) => body.visit(visit),
            Self::Ftp(body) => body.visit(visit),
            Self::Mqtt(body) => body.visit(visit),
            Self::Ldap(body) => body.visit(visit),
            Self::Tls(body) => body.visit(visit),
            Self::Smb(body) => body.visit(visit),
            Self::Nfs(body) => body.visit(visit),
            Self::Bootp(body) => body.visit(visit),
            Self::Dhcp(body) => body.visit(visit),
            Self::Radius(body) => body.visit(visit),
            Self::MalformedDns(body) => body.visit(visit),
            Self::Icmp(body) => body.visit(visit),
            Self::ProcessCreate(body) => body.visit(visit),
            Self::FileCreateTime(body) => body.visit(visit),
            Self::NetworkConnect(body) => body.visit(visit),
            Self::ProcessTerminate(body) => body.visit(visit),
            Self::ImageLoad(body) => body.visit(visit),
            Self::FileCreate(body) => body.visit(visit),
            Self::RegistryValueSet(body) => body.visit(visit),
            Self::RegistryKeyRename(body) => body.visit(visit),
            Self::FileCreateStreamHash(body) => body.visit(visit),
            Self::PipeEvent(body) => body.visit(visit),
            Self::DnsQuery(body) => body.visit(visit),
            Self::FileDelete(body) => body.visit(visit),
            Self::ProcessTamper(body) => body.visit(visit),
            Self::FileDeleteDetected(body) => body.visit(visit),
            Self::Netflow5(body) => body.visit(visit),
            Self::Netflow9(body) => body.visit(visit),
            Self::DriverLoad(body) => body.visit(visit),
            Self::CreateRemoteThread(body) => body.visit(visit),
            Self::RawAccessRead(body) => body.visit(visit),
            Self::ProcessAccess(body) => body.visit(visit),
            Self::RegistryObjectAddDel(body) => body.visit(visit),
            Self::WindowsEventLog(body) => body.visit(visit),
            Self::Journald(body) => body.visit(visit),
            Self::Auditd(body) => body.visit(visit),
            Self::Arp(body) => body.visit(visit),
            Self::SysmonServiceStateChange(body) => body.visit(visit),
            Self::SysmonConfigChange(body) => body.visit(visit),
            Self::SysmonError(body) => body.visit(visit),
            Self::Amsi(body) => body.visit(visit),
            Self::Etw(body) => body.visit(visit),
            Self::EndpointVerdict(body) => body.visit(visit),
            Self::MacosProcessExec(body) => body.visit(visit),
            Self::MacosProcessExit(body) => body.visit(visit),
            Self::MacosFile(body) => body.visit(visit),
            Self::MacosNetwork(body) => body.visit(visit),
            Self::MacosEvent(body) => body.visit(visit),
        }
    }
}

impl Texts for raw_event::EndpointVerdictRecord {
    fn visit(&self, visit: Visitor<'_>) {
        match self {
            Self::ProcessCreate(body) => body.visit(visit),
            Self::FileCreateTime(body) => body.visit(visit),
            Self::NetworkConnect(body) => body.visit(visit),
            Self::ProcessTerminate(body) => body.visit(visit),
            Self::DriverLoad(body) => body.visit(visit),
            Self::ImageLoad(body) => body.visit(visit),
            Self::CreateRemoteThread(body) => body.visit(visit),
            Self::RawAccessRead(body) => body.visit(visit),
            Self::ProcessAccess(body) => body.visit(visit),
            Self::FileCreate(body) => body.visit(visit),
            Self::RegistryObjectAddDel(body) => body.visit(visit),
            Self::RegistryValueSet(body) => body.visit(visit),
            Self::RegistryKeyRename(body) => body.visit(visit),
            Self::FileCreateStreamHash(body) => body.visit(visit),
            Self::PipeEvent(body) => body.visit(visit),
            Self::DnsQuery(body) => body.visit(visit),
            Self::FileDelete(body) => body.visit(visit),
            Self::ProcessTamper(body) => body.visit(visit),
            Self::FileDeleteDetected(body) => body.visit(visit),
            Self::SysmonServiceStateChange(body) => body.visit(visit),
            Self::SysmonConfigChange(body) => body.visit(visit),
            Self::SysmonError(body) => body.visit(visit),
            Self::WindowsEventLog(body) => body.visit(visit),
            Self::Journald(body) => body.visit(visit),
            Self::Auditd(body) => body.visit(visit),
            Self::Amsi(body) => body.visit(visit),
        }
    }
}

impl Texts for raw_event::EndpointVerdict {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            verdict_id: _,
            reason: _,
            pack_sha256,
            pack_version: _,
            hog_revision: _,
            rule,
            matched_kind: _,
            matched_fields,
            value_truncated: _,
            dedup_key: _,
            process_guid,
            parent_process_guid,
            image,
            target_filename,
            sha256,
            event_record_id: _,
            record,
            record_truncated: _,
            action: _,
            minute: _,
            dropped,
            endpoint,
        } = self;
        pack_sha256.visit(visit);
        rule.visit(visit);
        matched_fields.visit(visit);
        process_guid.visit(visit);
        parent_process_guid.visit(visit);
        image.visit(visit);
        target_filename.visit(visit);
        sha256.visit(visit);
        // The evidence record repeats the verdict's own header, which is the one
        // that names the host of this event.
        record.visit(&mut |text| {
            visit(match text {
                Text::Hostname(text) => Text::Other(text),
                text => text,
            });
        });
        dropped.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::EndpointVerdictRule {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            source,
            source_rule_id,
            source_version,
            title,
            severity,
            author,
            license,
            techniques,
            tactics,
        } = self;
        source.visit(visit);
        source_rule_id.visit(visit);
        source_version.visit(visit);
        title.visit(visit);
        severity.visit(visit);
        author.visit(visit);
        license.visit(visit);
        techniques.visit(visit);
        tactics.visit(visit);
    }
}

impl Texts for raw_event::DroppedVerdicts {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            source,
            source_rule_id,
            count: _,
        } = self;
        source.visit(visit);
        source_rule_id.visit(visit);
    }
}

impl Texts for raw_event::SysmonServiceStateChange {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            state,
            version,
            schema_version,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        state.visit(visit);
        version.visit(visit);
        schema_version.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::SysmonConfigChange {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            configuration,
            configuration_file_hash,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        configuration.visit(visit);
        configuration_file_hash.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::SysmonError {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            id,
            description,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        id.visit(visit);
        description.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::Amsi {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            app_name,
            app_family,
            content_name: _, // credential
            session: _,
            process_id: _,
            process_start_time: _,
            process_image,
            user_sid,
            content_state,
            content_text: _,  // credential
            content_bytes: _, // credential
            original_size: _,
            truncated: _,
            content_sha256,
            stored_sha256,
            suppressed_count: _,
            provider_dropped: _,
            endpoint,
        } = self;
        app_name.visit(visit);
        app_family.visit(visit);
        process_image.visit(visit);
        user_sid.visit(visit);
        content_state.visit(visit);
        content_sha256.visit(visit);
        stored_sha256.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::Etw {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            provider,
            provider_guid: _,
            event_id: _,
            version: _,
            level: _,
            opcode: _,
            task: _,
            keywords: _,
            process_id: _,
            thread_id: _,
            process_start_time: _,
            process_image,
            properties,
            endpoint,
        } = self;
        provider.visit(visit);
        process_image.visit(visit);
        properties.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::Arp {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            start_time: _,
            op: _,
            sender_mac: _,
            sender_ip: _,
            target_mac: _,
            target_ip: _,
            eth_src_mac: _,
            eth_dst_mac: _,
            gratuitous: _,
            origin: _,
        } = self;
    }
}

impl Texts for raw_event::Conn {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            conn_state,
            start_time: _,
            duration: _,
            service,
            orig_bytes: _,
            resp_bytes: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            continued: _,
            orig_missed_bytes: _,
            resp_missed_bytes: _,
            origin: _,
        } = self;
        conn_state.visit(visit);
        service.visit(visit);
    }
}

impl Texts for raw_event::DnsQuestion {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            name,
            qtype: _,
            qclass: _,
        } = self;
        name.visit(visit);
    }
}

impl Texts for raw_event::DnsResourceRecord {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            name,
            rtype: _,
            class: _,
            ttl: _,
            data,
        } = self;
        name.visit(visit);
        data.visit(visit);
    }
}

impl Texts for raw_event::DnsEdns {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            udp_payload_size: _,
            extended_rcode: _,
            version: _,
            dnssec_ok: _,
            options,
        } = self;
        options.visit(visit);
    }
}

impl Texts for raw_event::DnsEdnsOption {
    fn visit(&self, _: Visitor<'_>) {
        let Self { code: _, data: _ } = self;
    }
}

impl Texts for raw_event::Dns {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            query,
            trans_id: _,
            rtt: _,
            qclass: _,
            qtype: _,
            rcode: _,
            aa_flag: _,
            tc_flag: _,
            rd_flag: _,
            ra_flag: _,
            ad_flag: _,
            cd_flag: _,
            answers,
            authorities,
            additionals,
            edns,
            origin: _,
        } = self;
        query.visit(visit);
        answers.visit(visit);
        authorities.visit(visit);
        additionals.visit(visit);
        edns.visit(visit);
    }
}

impl Texts for raw_event::MalformedDns {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            trans_id: _,
            flags: _,
            question_count: _,
            answer_count: _,
            authority_count: _,
            additional_count: _,
            query_count: _,
            resp_count: _,
            query_bytes: _,
            resp_bytes: _,
            query_body: _,
            resp_body: _,
            origin: _,
        } = self;
    }
}

impl Texts for raw_event::Http {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            method,
            host,
            uri: _,     // credential
            referer: _, // credential
            version,
            user_agent,
            request_len: _,
            response_len: _,
            status_code: _,
            status_msg,
            username,
            password: _, // credential
            cookie: _,   // credential
            content_encoding,
            content_type,
            cache_control,
            filenames,
            mime_types,
            body: _, // credential
            state,
            request_header_names,
            accept,
            connection,
            accept_encoding,
            accept_language,
            pragma,
            file_sha256,
            omitted_files: _,
            origin: _,
        } = self;
        method.visit(visit);
        visit(Text::HttpHost(host));
        version.visit(visit);
        user_agent.visit(visit);
        status_msg.visit(visit);
        visit(Text::UserName(username));
        content_encoding.visit(visit);
        content_type.visit(visit);
        cache_control.visit(visit);
        filenames.visit(visit);
        mime_types.visit(visit);
        state.visit(visit);
        request_header_names.visit(visit);
        accept.visit(visit);
        connection.visit(visit);
        accept_encoding.visit(visit);
        accept_language.visit(visit);
        pragma.visit(visit);
        file_sha256.visit(visit);
    }
}

impl Texts for raw_event::Rdp {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            cookie,
            origin: _,
        } = self;
        cookie.visit(visit);
    }
}

impl Texts for raw_event::Smtp {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            mailfrom,
            date,
            from,
            to,
            subject,
            agent,
            state,
            message_sha256,
            origin: _,
        } = self;
        mailfrom.visit(visit);
        date.visit(visit);
        from.visit(visit);
        to.visit(visit);
        subject.visit(visit);
        agent.visit(visit);
        state.visit(visit);
        message_sha256.visit(visit);
    }
}

impl Texts for raw_event::Ntlm {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            protocol,
            username,
            hostname,
            domainname,
            success,
            origin: _,
        } = self;
        protocol.visit(visit);
        visit(Text::UserName(username));
        visit(Text::Hostname(hostname));
        domainname.visit(visit);
        success.visit(visit);
    }
}

impl Texts for raw_event::Kerberos {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            client_time: _,
            server_time: _,
            error_code: _,
            client_realm,
            cname_type: _,
            cname,
            realm,
            sname_type: _,
            sname,
            origin: _,
        } = self;
        client_realm.visit(visit);
        cname.visit(visit);
        realm.visit(visit);
        sname.visit(visit);
    }
}

impl Texts for raw_event::Ssh {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            client,
            server,
            cipher_alg,
            mac_alg,
            compression_alg,
            kex_alg,
            host_key_alg,
            hassh_algorithms,
            hassh,
            hassh_server_algorithms,
            hassh_server,
            client_shka,
            server_shka,
            origin: _,
        } = self;
        client.visit(visit);
        server.visit(visit);
        cipher_alg.visit(visit);
        mac_alg.visit(visit);
        compression_alg.visit(visit);
        kex_alg.visit(visit);
        host_key_alg.visit(visit);
        hassh_algorithms.visit(visit);
        hassh.visit(visit);
        hassh_server_algorithms.visit(visit);
        hassh_server.visit(visit);
        client_shka.visit(visit);
        server_shka.visit(visit);
    }
}

impl Texts for raw_event::DceRpc {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            context,
            request,
            omitted_contexts: _,
            omitted_requests: _,
            origin: _,
        } = self;
        context.visit(visit);
        request.visit(visit);
    }
}

impl Texts for raw_event::DceRpcContext {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            id: _,
            abstract_syntax: _,
            abstract_major: _,
            abstract_minor: _,
            transfer_syntax: _,
            transfer_major: _,
            transfer_minor: _,
            acceptance: _,
            reason: _,
        } = self;
    }
}

impl Texts for raw_event::Ftp {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            user,
            password: _, // credential
            commands,
            part: _,
            origin: _,
        } = self;
        visit(Text::UserName(user));
        commands.visit(visit);
    }
}

impl Texts for raw_event::FtpCommand {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            command,
            reply_code,
            reply_msg,
            data_passive: _,
            data_orig_addr: _,
            data_resp_addr: _,
            data_resp_port: _,
            file,
            file_size: _,
            file_id,
            time: _,
            file_sha256,
            user,
        } = self;
        command.visit(visit);
        reply_code.visit(visit);
        reply_msg.visit(visit);
        file.visit(visit);
        file_id.visit(visit);
        file_sha256.visit(visit);
        user.visit(visit);
    }
}

impl Texts for raw_event::Mqtt {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            protocol,
            version: _,
            client_id,
            connack_reason: _,
            subscribe,
            suback_reason: _,
            omitted_subscriptions: _,
            origin: _,
        } = self;
        protocol.visit(visit);
        client_id.visit(visit);
        subscribe.visit(visit);
    }
}

impl Texts for raw_event::Ldap {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            message_id: _,
            version: _,
            opcode,
            result,
            diagnostic_message,
            object,
            argument: _, // credential
            times: _,
            omitted_operations: _,
            origin: _,
        } = self;
        opcode.visit(visit);
        result.visit(visit);
        diagnostic_message.visit(visit);
        object.visit(visit);
    }
}

impl Texts for raw_event::Tls {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            server_name,
            alpn_protocol,
            ja3,
            version,
            client_cipher_suites: _,
            client_extensions: _,
            cipher: _,
            extensions: _,
            ja3s,
            serial,
            subject_country,
            subject_org_name,
            subject_common_name,
            validity_not_before: _,
            validity_not_after: _,
            subject_alt_name,
            issuer_country,
            issuer_org_name,
            issuer_org_unit_name,
            issuer_common_name,
            last_alert: _,
            ja4,
            origin: _,
        } = self;
        server_name.visit(visit);
        alpn_protocol.visit(visit);
        ja3.visit(visit);
        version.visit(visit);
        ja3s.visit(visit);
        serial.visit(visit);
        subject_country.visit(visit);
        subject_org_name.visit(visit);
        subject_common_name.visit(visit);
        subject_alt_name.visit(visit);
        issuer_country.visit(visit);
        issuer_org_name.visit(visit);
        issuer_org_unit_name.visit(visit);
        issuer_common_name.visit(visit);
        ja4.visit(visit);
    }
}

impl Texts for raw_event::Smb {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            command: _,
            path,
            service,
            file_name,
            file_size: _,
            resource_type: _,
            fid: _,
            create_time: _,
            access_time: _,
            write_time: _,
            change_time: _,
            dialect: _,
            status: _,
            session_id: _,
            tree_id: _,
            user,
            domain,
            desired_access: _,
            create_disposition: _,
            create_action: _,
            read_bytes: _,
            write_bytes: _,
            new_file_name,
            deleted: _,
            encrypted: _,
            continued: _,
            previous_session_id: _,
            server_guid: _,
            origin: _,
        } = self;
        path.visit(visit);
        service.visit(visit);
        file_name.visit(visit);
        user.visit(visit);
        domain.visit(visit);
        new_file_name.visit(visit);
    }
}

impl Texts for raw_event::Nfs {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            read_files,
            write_files,
            part: _,
            origin: _,
        } = self;
        read_files.visit(visit);
        write_files.visit(visit);
    }
}

impl Texts for raw_event::Bootp {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            op: _,
            htype: _,
            hops: _,
            xid: _,
            ciaddr: _,
            yiaddr: _,
            siaddr: _,
            giaddr: _,
            chaddr: _,
            sname,
            file,
            origin: _,
        } = self;
        sname.visit(visit);
        file.visit(visit);
    }
}

impl Texts for raw_event::Dhcp {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            msg_type: _,
            ciaddr: _,
            yiaddr: _,
            siaddr: _,
            giaddr: _,
            subnet_mask: _,
            router: _,
            domain_name_server: _,
            req_ip_addr: _,
            lease_time: _,
            server_id: _,
            param_req_list: _,
            message,
            renewal_time: _,
            rebinding_time: _,
            class_id: _,
            client_id_type: _,
            client_id: _,
            options: _, // credential
            origin: _,
        } = self;
        message.visit(visit);
    }
}

impl Texts for raw_event::Radius {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            id: _,
            code: _,
            resp_code: _,
            auth,
            resp_auth,
            user_name: _,
            user_passwd: _, // credential
            chap_passwd: _, // credential
            nas_ip: _,
            nas_port: _,
            state: _,
            nas_id: _,
            nas_port_type: _,
            message,
            origin: _,
        } = self;
        auth.visit(visit);
        resp_auth.visit(visit);
        message.visit(visit);
    }
}

impl Texts for raw_event::Icmp {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            orig_addr: _,
            resp_addr: _,
            proto: _,
            start_time: _,
            duration: _,
            orig_pkts: _,
            resp_pkts: _,
            orig_l2_bytes: _,
            resp_l2_bytes: _,
            icmp_type: _,
            icmp_code: _,
            id: _,
            seq_num: _,
            data_len: _,
            payload: _,
            origin: _,
        } = self;
    }
}

impl Texts for raw_event::EndpointHeader {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            endpoint_id: _,
            stream: _,
            seq: _,
            event_time: _,
            collected_at: _,
            clock_offset,
            hostname,
            ips: _,
            default_route_ip: _,
            net_state_source: _,
            os_family: _,
            os_version,
            collection_mode: _,
            process_key: _,
            schema: _,
        } = self;
        clock_offset.visit(visit);
        visit(Text::Hostname(hostname));
        os_version.visit(visit);
    }
}

impl Texts for raw_event::ClockOffset {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            offset_ms: _,
            uncertainty_ms: _,
            measured_at: _,
        } = self;
    }
}

impl Texts for raw_event::MacosProcessExec {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            command_line: _, // credential
            args: _,         // credential
            args_truncated: _,
            current_directory,
            script_path,
            tty,
            cdhash,
            sha256,
            quarantined: _,
            previous_process_key: _,
            parent_process_key: _,
            parent_process_id: _,
            parent_image,
            parent_command_line: _, // credential
            responsible_process_key: _,
            responsible_image,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        current_directory.visit(visit);
        script_path.visit(visit);
        tty.visit(visit);
        cdhash.visit(visit);
        sha256.visit(visit);
        parent_image.visit(visit);
        responsible_image.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosProcessExit {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            exit_code: _,
            signal: _,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosFile {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            target_filename,
            previous_filename,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        target_filename.visit(visit);
        previous_filename.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosNetwork {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            flow_id: _,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            via_process_id: _,
            via_image,
            protocol: _,
            initiated: _,
            local_ip: _,
            local_port: _,
            remote_ip: _,
            remote_port: _,
            remote_hostname,
            dns_query,
            dns_count: _,
            ended_at: _,
            bytes_in: _,
            bytes_out: _,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        via_image.visit(visit);
        remote_hostname.visit(visit);
        dns_query.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosEvent {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            senta_kind: _,
            event,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            submitter_image,
            fields,
            endpoint,
        } = self;
        event.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        submitter_image.visit(visit);
        fields.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::ProcessCreate {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            file_version,
            description,
            product,
            company,
            original_file_name,
            command_line: _, // credential
            current_directory,
            user,
            logon_guid,
            logon_id: _,
            terminal_session_id: _,
            integrity_level,
            hashes,
            parent_process_guid,
            parent_process_id: _,
            parent_image,
            parent_command_line: _, // credential
            parent_user,
            endpoint,
            logon_id_full: _,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        file_version.visit(visit);
        description.visit(visit);
        product.visit(visit);
        company.visit(visit);
        original_file_name.visit(visit);
        current_directory.visit(visit);
        visit(Text::UserName(user));
        logon_guid.visit(visit);
        integrity_level.visit(visit);
        hashes.visit(visit);
        parent_process_guid.visit(visit);
        parent_image.visit(visit);
        parent_user.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::FileCreateTime {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            target_filename,
            creation_utc_time: _,
            previous_creation_utc_time: _,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_filename.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::NetworkConnect {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            user,
            protocol,
            initiated: _,
            source_is_ipv6: _,
            source_ip: _,
            source_hostname,
            source_port: _,
            source_port_name,
            destination_is_ipv6: _,
            destination_ip: _,
            destination_hostname,
            destination_port: _,
            destination_port_name,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        visit(Text::UserName(user));
        protocol.visit(visit);
        source_hostname.visit(visit);
        source_port_name.visit(visit);
        destination_hostname.visit(visit);
        destination_port_name.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::ProcessTerminate {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::ImageLoad {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            image_loaded,
            file_version,
            description,
            product,
            company,
            original_file_name,
            hashes,
            signed: _,
            signature,
            signature_status,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        image_loaded.visit(visit);
        file_version.visit(visit);
        description.visit(visit);
        product.visit(visit);
        company.visit(visit);
        original_file_name.visit(visit);
        hashes.visit(visit);
        signature.visit(visit);
        signature_status.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::FileCreate {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            target_filename,
            creation_utc_time: _,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_filename.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::RegistryValueSet {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            event_type,
            process_guid,
            process_id: _,
            image,
            target_object,
            details: _, // credential
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        event_type.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_object.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::RegistryKeyRename {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            event_type,
            process_guid,
            process_id: _,
            image,
            target_object,
            new_name,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        event_type.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_object.visit(visit);
        new_name.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::FileCreateStreamHash {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            target_filename,
            creation_utc_time: _,
            hash,
            contents: _, // credential
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_filename.visit(visit);
        hash.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::PipeEvent {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            event_type,
            process_guid,
            process_id: _,
            pipe_name,
            image,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        event_type.visit(visit);
        process_guid.visit(visit);
        pipe_name.visit(visit);
        image.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::DnsQuery {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            query_name,
            query_status: _,
            query_results,
            image,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        query_name.visit(visit);
        query_results.visit(visit);
        image.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::FileDelete {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            user,
            image,
            target_filename,
            hashes,
            is_executable: _,
            archived: _,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        visit(Text::UserName(user));
        image.visit(visit);
        target_filename.visit(visit);
        hashes.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::ProcessTamper {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            tamper_type,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        tamper_type.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::FileDeleteDetected {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            user,
            image,
            target_filename,
            hashes,
            is_executable: _,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        visit(Text::UserName(user));
        image.visit(visit);
        target_filename.visit(visit);
        hashes.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::DriverLoad {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            image_loaded,
            hashes,
            signed: _,
            signature,
            signature_status,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        image_loaded.visit(visit);
        hashes.visit(visit);
        signature.visit(visit);
        signature_status.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::CreateRemoteThread {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            source_process_guid,
            source_process_id: _,
            source_image,
            target_process_guid,
            target_process_id: _,
            target_image,
            new_thread_id: _,
            start_address,
            start_module,
            start_function,
            source_user,
            target_user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        source_process_guid.visit(visit);
        source_image.visit(visit);
        target_process_guid.visit(visit);
        target_image.visit(visit);
        start_address.visit(visit);
        start_module.visit(visit);
        start_function.visit(visit);
        source_user.visit(visit);
        target_user.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::RawAccessRead {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            process_guid,
            process_id: _,
            image,
            device,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        device.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::ProcessAccess {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            source_process_guid,
            source_process_id: _,
            source_thread_id: _,
            source_image,
            target_process_guid,
            target_process_id: _,
            target_image,
            granted_access: _,
            call_trace,
            source_user,
            target_user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        source_process_guid.visit(visit);
        source_image.visit(visit);
        target_process_guid.visit(visit);
        target_image.visit(visit);
        call_trace.visit(visit);
        source_user.visit(visit);
        target_user.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::RegistryObjectAddDel {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            agent_name,
            agent_id,
            event_type,
            process_guid,
            process_id: _,
            image,
            target_object,
            user,
            endpoint,
        } = self;
        agent_name.visit(visit);
        agent_id.visit(visit);
        event_type.visit(visit);
        process_guid.visit(visit);
        image.visit(visit);
        target_object.visit(visit);
        visit(Text::UserName(user));
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::Netflow5 {
    fn visit(&self, _: Visitor<'_>) {
        let Self {
            src_addr: _,
            dst_addr: _,
            next_hop: _,
            input: _,
            output: _,
            d_pkts: _,
            d_octets: _,
            first: _,
            last: _,
            src_port: _,
            dst_port: _,
            tcp_flags: _,
            prot: _,
            tos: _,
            src_as: _,
            dst_as: _,
            src_mask: _,
            dst_mask: _,
            sequence: _,
            engine_type: _,
            engine_id: _,
            sampling_mode: _,
            sampling_rate: _,
        } = self;
    }
}

impl Texts for raw_event::Netflow9 {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            sequence: _,
            source_id: _,
            template_id: _,
            orig_addr: _,
            orig_port: _,
            resp_addr: _,
            resp_port: _,
            proto: _,
            contents,
        } = self;
        contents.visit(visit);
    }
}

impl Texts for raw_event::WindowsEventLog {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            channel,
            provider,
            event_id: _,
            version: _,
            level: _,
            task: _,
            opcode: _,
            keywords: _,
            record_id: _,
            computer,
            user_sid,
            event_data,
            user_data_xml: _, // credential
            endpoint,
        } = self;
        channel.visit(visit);
        provider.visit(visit);
        computer.visit(visit);
        user_sid.visit(visit);
        event_data.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::EventData {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            name,
            value: _, // credential
        } = self;
        name.visit(visit);
    }
}

impl Texts for raw_event::Journald {
    fn visit(&self, visit: Visitor<'_>) {
        let Self { fields, endpoint } = self;
        fields.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::Auditd {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            serial: _,
            records,
            endpoint,
        } = self;
        records.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::AuditRecord {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            record_type,
            fields,
        } = self;
        record_type.visit(visit);
        fields.visit(visit);
    }
}

impl Texts for raw_event::LogField {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            name,
            value: _, // credential
        } = self;
        name.visit(visit);
    }
}

impl Texts for raw_event::MacosProcessExec {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            command_line: _, // credential
            args: _,         // credential
            args_truncated: _,
            current_directory,
            script_path,
            tty,
            cdhash,
            sha256,
            quarantined: _,
            previous_process_key: _,
            parent_process_key: _,
            parent_process_id: _,
            parent_image,
            parent_command_line: _, // credential
            responsible_process_key: _,
            responsible_image,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        current_directory.visit(visit);
        script_path.visit(visit);
        tty.visit(visit);
        cdhash.visit(visit);
        sha256.visit(visit);
        parent_image.visit(visit);
        responsible_image.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosProcessExit {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            exit_code: _,
            signal: _,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosFile {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            target_filename,
            previous_filename,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        target_filename.visit(visit);
        previous_filename.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosNetwork {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            action,
            flow_id: _,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            via_process_id: _,
            via_image,
            protocol: _,
            initiated: _,
            local_ip: _,
            local_port: _,
            remote_ip: _,
            remote_port: _,
            remote_hostname,
            dns_query,
            dns_count: _,
            ended_at: _,
            bytes_in: _,
            bytes_out: _,
            endpoint,
        } = self;
        action.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        via_image.visit(visit);
        remote_hostname.visit(visit);
        dns_query.visit(visit);
        endpoint.visit(visit);
    }
}

impl Texts for raw_event::MacosEvent {
    fn visit(&self, visit: Visitor<'_>) {
        let Self {
            senta_kind: _,
            event,
            process_id: _,
            image,
            signing_id,
            team_id,
            platform_binary: _,
            user_id: _,
            user,
            submitter_image,
            fields,
            endpoint,
        } = self;
        event.visit(visit);
        image.visit(visit);
        signing_id.visit(visit);
        team_id.visit(visit);
        if let Some(user) = user {
            visit(Text::UserName(user));
        }
        submitter_image.visit(visit);
        fields.visit(visit);
        endpoint.visit(visit);
    }
}

#[cfg(test)]
mod tests;
