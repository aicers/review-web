//! GraphQL forms of observed device fingerprints and attributes.

use async_graphql::{Enum, SimpleObject, Union};
use itertools::Itertools;
use review_protocol::types::DaiObservationBody;

use super::{Timestamp, timestamp};

/// The DHCP client message.
#[derive(Clone, Copy, Enum, Eq, PartialEq)]
#[graphql(remote = "review_protocol::types::DaiDhcpClientMsg")]
enum DaiDhcpClientMsg {
    /// A DHCPDISCOVER message.
    Discover,
    /// A DHCPREQUEST message.
    Request,
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .format_with("", |byte, f| f(&format_args!("{byte:02x}")))
        .to_string()
}

fn mac_text(bytes: [u8; 6]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// A DHCP client fingerprint and its sighting times.
#[derive(SimpleObject)]
pub(super) struct DaiDhcpFingerprint {
    mac: String,
    msg: DaiDhcpClientMsg,
    param_req_list: Vec<u8>,
    class_id: String,
    client_id_type: Option<u8>,
    client_arch: Vec<u16>,
    lease_secs: Option<u32>,
    htype: u8,
    hops: u8,
    flags: u16,
    sname: String,
    file: String,
    ip_ttl: Option<u8>,
    renewing: bool,
    first_seen: Timestamp,
    last_seen: Timestamp,
}

/// An mDNS advertisement attached to a device.
#[derive(SimpleObject)]
pub(super) struct DaiMdnsAttribute {
    site: String,
    ip: String,
    first_seen: Timestamp,
    last_seen: Timestamp,
    host: String,
    services: Vec<String>,
    txt: Vec<String>,
}

/// A TCP SYN fingerprint attached to a device.
#[derive(SimpleObject)]
pub(super) struct DaiSynFingerprintAttribute {
    site: String,
    ip: String,
    first_seen: Timestamp,
    last_seen: Timestamp,
    mac: Option<String>,
    ip_ttl: u8,
    df: bool,
    tcp_flags: u8,
    window: u16,
    window_scale: Option<u8>,
    mss: Option<u16>,
    options: Vec<u8>,
}

/// An SSDP advertisement attached to a device.
#[derive(SimpleObject)]
pub(super) struct DaiSsdpAttribute {
    site: String,
    ip: String,
    first_seen: Timestamp,
    last_seen: Timestamp,
    kind: String,
    usn: String,
    server: String,
}

/// A `DHCPv6` delegated prefix attached to a device.
#[derive(SimpleObject)]
pub(super) struct DaiDhcpv6PrefixAttribute {
    site: String,
    ip: String,
    first_seen: Timestamp,
    last_seen: Timestamp,
    prefix_len: u8,
    duid: String,
    duid_type: u16,
    duid_mac: Option<String>,
    iaid: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    server_duid: String,
}

/// An attribute attached to a device through an address binding.
#[derive(Union)]
pub(super) enum DaiObservedAttribute {
    Mdns(DaiMdnsAttribute),
    SynFingerprint(DaiSynFingerprintAttribute),
    Ssdp(DaiSsdpAttribute),
    Dhcpv6Prefix(DaiDhcpv6PrefixAttribute),
}

pub(super) fn fingerprint(row: &review_database::DaiDhcpFingerprint) -> Option<DaiDhcpFingerprint> {
    let DaiObservationBody::DhcpFingerprint {
        mac,
        msg,
        param_req_list,
        class_id,
        client_id_type,
        client_arch,
        lease_secs,
        htype,
        hops,
        flags,
        sname,
        file,
        ip_ttl,
        renewing,
    } = &row.body
    else {
        return None;
    };
    Some(DaiDhcpFingerprint {
        mac: mac_text(*mac),
        msg: (*msg).into(),
        param_req_list: param_req_list.clone(),
        class_id: hex(class_id),
        client_id_type: *client_id_type,
        client_arch: client_arch.clone(),
        lease_secs: *lease_secs,
        htype: *htype,
        hops: *hops,
        flags: *flags,
        sname: sname.clone(),
        file: file.clone(),
        ip_ttl: *ip_ttl,
        renewing: *renewing,
        first_seen: timestamp(row.first_seen),
        last_seen: timestamp(row.last_seen),
    })
}

pub(super) fn attribute(
    row: &review_database::DaiObservedAttribute,
) -> Option<DaiObservedAttribute> {
    match &row.body {
        DaiObservationBody::MdnsAdvert {
            host,
            services,
            txt,
            ..
        } => Some(DaiObservedAttribute::Mdns(DaiMdnsAttribute {
            site: row.site.clone(),
            ip: row.ip.to_string(),
            first_seen: timestamp(row.first_seen),
            last_seen: timestamp(row.last_seen),
            host: host.clone(),
            services: services.clone(),
            txt: txt.clone(),
        })),
        DaiObservationBody::SynFingerprint {
            mac,
            ip_ttl,
            df,
            tcp_flags,
            window,
            window_scale,
            mss,
            options,
            ..
        } => Some(DaiObservedAttribute::SynFingerprint(
            DaiSynFingerprintAttribute {
                site: row.site.clone(),
                ip: row.ip.to_string(),
                first_seen: timestamp(row.first_seen),
                last_seen: timestamp(row.last_seen),
                mac: mac.map(mac_text),
                ip_ttl: *ip_ttl,
                df: *df,
                tcp_flags: *tcp_flags,
                window: *window,
                window_scale: *window_scale,
                mss: *mss,
                options: options.clone(),
            },
        )),
        DaiObservationBody::SsdpAdvert {
            kind, usn, server, ..
        } => Some(DaiObservedAttribute::Ssdp(DaiSsdpAttribute {
            site: row.site.clone(),
            ip: row.ip.to_string(),
            first_seen: timestamp(row.first_seen),
            last_seen: timestamp(row.last_seen),
            kind: kind.clone(),
            usn: usn.clone(),
            server: server.clone(),
        })),
        DaiObservationBody::Dhcpv6Lease {
            prefix_len: Some(prefix_len),
            duid,
            duid_type,
            duid_mac,
            iaid,
            valid_lifetime,
            preferred_lifetime,
            server_duid,
            ..
        } => Some(DaiObservedAttribute::Dhcpv6Prefix(
            DaiDhcpv6PrefixAttribute {
                site: row.site.clone(),
                ip: row.ip.to_string(),
                first_seen: timestamp(row.first_seen),
                last_seen: timestamp(row.last_seen),
                prefix_len: *prefix_len,
                duid: hex(duid),
                duid_type: *duid_type,
                duid_mac: duid_mac.map(mac_text),
                iaid: *iaid,
                valid_lifetime: *valid_lifetime,
                preferred_lifetime: *preferred_lifetime,
                server_duid: hex(server_duid),
            },
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use review_protocol::types::{DaiDhcpv6Msg, DaiObservationKind, DaiSide};

    use super::*;

    #[test]
    fn absent_fingerprint_fields_and_empty_lists_are_preserved() {
        let row = review_database::DaiDhcpFingerprint {
            mac: "ab:cd:ef:00:01:02".into(),
            body: DaiObservationBody::DhcpFingerprint {
                mac: [171, 205, 239, 0, 1, 2],
                msg: review_protocol::types::DaiDhcpClientMsg::Discover,
                param_req_list: vec![],
                class_id: vec![],
                client_id_type: None,
                client_arch: vec![],
                lease_secs: None,
                htype: 1,
                hops: 0,
                flags: 0,
                sname: String::new(),
                file: String::new(),
                ip_ttl: None,
                renewing: false,
            },
            first_seen: 1,
            last_seen: 2,
        };
        let fingerprint = fingerprint(&row).unwrap();
        assert_eq!(fingerprint.mac, "ab:cd:ef:00:01:02");
        assert!(fingerprint.msg == DaiDhcpClientMsg::Discover);
        assert_eq!(fingerprint.param_req_list, Vec::<u8>::new());
        assert_eq!(fingerprint.class_id, "");
        assert_eq!(fingerprint.client_arch, Vec::<u16>::new());
        assert_eq!(fingerprint.client_id_type, None);
        assert_eq!(fingerprint.lease_secs, None);
        assert_eq!(fingerprint.ip_ttl, None);
        assert_eq!(fingerprint.first_seen, timestamp(1));
        assert_eq!(fingerprint.last_seen, timestamp(2));

        let row = review_database::DaiObservedAttribute {
            kind: DaiObservationKind::SynFingerprint,
            body: DaiObservationBody::SynFingerprint {
                ip: "2001:db8::1".parse().unwrap(),
                mac: None,
                ip_ttl: 64,
                df: false,
                tcp_flags: 2,
                window: 0,
                window_scale: None,
                mss: None,
                options: vec![],
            },
            site: "testsite".into(),
            ip: "2001:db8::2".parse().unwrap(),
            first_seen: 1,
            last_seen: 2,
        };
        let Some(DaiObservedAttribute::SynFingerprint(syn)) = attribute(&row) else {
            panic!("a SYN fingerprint without optional fields converts");
        };
        assert_eq!(syn.mac, None);
        assert_eq!(syn.window_scale, None);
        assert_eq!(syn.mss, None);
        assert_eq!(syn.options, Vec::<u8>::new());
        assert_eq!(syn.ip, "2001:db8::2");
        assert_eq!(syn.first_seen, timestamp(1));
        assert_eq!(syn.last_seen, timestamp(2));
    }

    #[test]
    fn prefix_conversion_and_unsupported_rows() {
        let ip = "2001:db8::1".parse().unwrap();
        let mut row = review_database::DaiObservedAttribute {
            kind: DaiObservationKind::Dhcpv6Lease,
            body: DaiObservationBody::Dhcpv6Lease {
                time: 1,
                msg: DaiDhcpv6Msg::Reply,
                duid: vec![0, 255],
                duid_type: 3,
                duid_mac: Some([2, 0, 0, 0, 0, 255]),
                iaid: 42,
                ip,
                prefix_len: Some(64),
                valid_lifetime: 3600,
                preferred_lifetime: 1800,
                server_duid: vec![171, 205],
                server_ip: ip,
                link_addr: None,
            },
            site: "testsite".into(),
            ip: "2001:db8::2".parse().unwrap(),
            first_seen: 1,
            last_seen: 2,
        };
        let Some(DaiObservedAttribute::Dhcpv6Prefix(prefix)) = attribute(&row) else {
            panic!("a delegated prefix converts");
        };
        assert_eq!(prefix.prefix_len, 64);
        assert_eq!(prefix.duid, "00ff");
        assert_eq!(prefix.server_duid, "abcd");
        assert_eq!(prefix.duid_mac.as_deref(), Some("02:00:00:00:00:ff"));
        assert_eq!(prefix.duid_type, 3);
        assert_eq!(prefix.iaid, 42);
        assert_eq!(prefix.valid_lifetime, 3600);
        assert_eq!(prefix.preferred_lifetime, 1800);
        assert_eq!(prefix.site, row.site);
        assert_eq!(prefix.ip, row.ip.to_string());
        assert_eq!(prefix.first_seen, timestamp(1));
        assert_eq!(prefix.last_seen, timestamp(2));
        if let DaiObservationBody::Dhcpv6Lease { prefix_len, .. } = &mut row.body {
            *prefix_len = None;
        }
        assert!(attribute(&row).is_none());
        row.body = DaiObservationBody::IpActivity {
            ip,
            side: DaiSide::Client,
        };
        assert!(attribute(&row).is_none());
        let fingerprint_row = review_database::DaiDhcpFingerprint {
            mac: "02:00:00:00:00:ff".into(),
            body: row.body,
            first_seen: 1,
            last_seen: 2,
        };
        assert!(fingerprint(&fingerprint_row).is_none());
    }
}
