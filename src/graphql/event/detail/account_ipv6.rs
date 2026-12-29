//! Stored account-attack and IPv6-spoofing evidence exposed in GraphQL.

use async_graphql::{Enum, Object, StringNumber};
use review_protocol::types as protocol;

use super::{mac_address, time_of};
use crate::graphql::{hex, timestamp::Timestamp};

/// The detail of a `NetworkPasswordSpray` detection.
pub(in crate::graphql::event) struct NetworkPasswordSprayDetail<'a>(
    pub(super) &'a protocol::NetworkPasswordSprayDetail,
);

/// The detail of a `NetworkPasswordSpray` detection.
#[Object]
impl NetworkPasswordSprayDetail<'_> {
    /// Distinct accounts with a failure.
    async fn accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.accounts)
    }

    /// Accounts, at most 64; those with `correctCredentialAt` first, then those with the most failures.
    async fn account_list(&self) -> Vec<AuthAccount<'_>> {
        self.0.account_list.iter().map(AuthAccount).collect()
    }

    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    async fn servers(&self) -> Vec<AuthServer<'_>> {
        self.0.servers.iter().map(AuthServer).collect()
    }

    /// Attempts answered with "wrong password" or "account locked".
    async fn failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.failures)
    }

    /// Failures whose account the records do not show.
    async fn unattributed_failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.unattributed_failures)
    }

    /// The source's own usual value of the number judged; null if not used.
    async fn usual_level(&self) -> Option<f64> {
        self.0.usual_level
    }

    /// Days that `usualLevel` rests on.
    async fn history_days(&self) -> StringNumber<u32> {
        StringNumber(self.0.history_days)
    }

    /// Share of the accounts that failed only a few times each, 0 to 1.
    async fn low_per_account_share(&self) -> f64 {
        self.0.low_per_account_share
    }

    /// For `Prefix`, the first address of the IPv6 /64; otherwise null.
    async fn prefix(&self) -> Option<String> {
        self.0.prefix.map(|address| address.to_string())
    }

    /// Accounts omitted from `accountList`.
    async fn truncated_accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_accounts)
    }

    /// Servers omitted from `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> NetworkPasswordSprayBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `NetworkPasswordGuessing` detection.
pub(in crate::graphql::event) struct NetworkPasswordGuessingDetail<'a>(
    pub(super) &'a protocol::NetworkPasswordGuessingDetail,
);

/// The detail of a `NetworkPasswordGuessing` detection.
#[Object]
impl NetworkPasswordGuessingDetail<'_> {
    /// More than 1 only for `NameForms` and `Grouped`.
    async fn accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.accounts)
    }

    /// Accounts, at most 64; those with `correctCredentialAt` first, then those with the most failures.
    async fn account_list(&self) -> Vec<AuthAccount<'_>> {
        self.0.account_list.iter().map(AuthAccount).collect()
    }

    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    async fn servers(&self) -> Vec<AuthServer<'_>> {
        self.0.servers.iter().map(AuthServer).collect()
    }

    /// Attempts answered with "wrong password" or "account locked".
    async fn failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.failures)
    }

    /// Distinct sources of the failures.
    async fn sources(&self) -> StringNumber<u64> {
        StringNumber(self.0.sources)
    }

    /// The first "account locked" answer. Returned as an RFC 3339 time in UTC with nanosecond precision.
    async fn locked_at(&self) -> async_graphql::Result<Option<Timestamp>> {
        self.0.locked_at.map(time_of).transpose()
    }

    /// Looks like a client that keeps sending an old password.
    async fn stale(&self) -> bool {
        self.0.stale
    }

    /// Whether all attempts sent one password; null if the records do not show it.
    async fn same_password(&self) -> Option<bool> {
        self.0.same_password
    }

    /// The last successful logon before the failures that the engine remembers. Returned as an RFC 3339 time in UTC with nanosecond precision.
    async fn last_success_before(&self) -> async_graphql::Result<Option<Timestamp>> {
        self.0.last_success_before.map(time_of).transpose()
    }

    /// Failures per hour.
    async fn per_hour(&self) -> f64 {
        self.0.per_hour
    }

    /// Accounts omitted from `accountList`.
    async fn truncated_accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_accounts)
    }

    /// Servers omitted from `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> NetworkPasswordGuessingBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `AccountEnumeration` detection.
pub(in crate::graphql::event) struct AccountEnumerationDetail<'a>(
    pub(super) &'a protocol::AccountEnumerationDetail,
);

/// The detail of a `AccountEnumeration` detection.
#[Object]
impl AccountEnumerationDetail<'_> {
    /// Distinct names counted.
    async fn names(&self) -> StringNumber<u64> {
        StringNumber(self.0.names)
    }

    /// Of them, those answered with "no such account".
    async fn unknown_names(&self) -> StringNumber<u64> {
        StringNumber(self.0.unknown_names)
    }

    /// Of them, those whose answer shows that the account exists, without a logon after it.
    async fn existing_names(&self) -> StringNumber<u64> {
        StringNumber(self.0.existing_names)
    }

    /// Accounts, at most 64; those with `correctCredentialAt` first, then those with the most failures.
    async fn account_list(&self) -> Vec<AuthAccount<'_>> {
        self.0.account_list.iter().map(AuthAccount).collect()
    }

    /// Servers, at most 64; one entry per address, port and protocol, ordered by most failures.
    async fn servers(&self) -> Vec<AuthServer<'_>> {
        self.0.servers.iter().map(AuthServer).collect()
    }

    /// The source's own usual value of the number judged; null if not used.
    async fn usual_level(&self) -> Option<f64> {
        self.0.usual_level
    }

    /// Days that `usualLevel` rests on.
    async fn history_days(&self) -> StringNumber<u32> {
        StringNumber(self.0.history_days)
    }

    /// For `Prefix`, the first address of the IPv6 /64; otherwise null.
    async fn prefix(&self) -> Option<String> {
        self.0.prefix.map(|address| address.to_string())
    }

    /// Accounts omitted from `accountList`.
    async fn truncated_accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_accounts)
    }

    /// Servers omitted from `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> AccountEnumerationBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `NetworkKerberoasting` detection.
pub(in crate::graphql::event) struct NetworkKerberoastingDetail<'a>(
    pub(super) &'a protocol::NetworkKerberoastingDetail,
);

/// The detail of a `NetworkKerberoasting` detection.
#[Object]
impl NetworkKerberoastingDetail<'_> {
    /// The account name as in the record.
    async fn account(&self) -> &str {
        &self.0.account
    }

    /// The Kerberos realm, if present.
    async fn realm(&self) -> Option<&str> {
        self.0.realm.as_deref()
    }

    /// Distinct services counted.
    async fn services(&self) -> StringNumber<u64> {
        StringNumber(self.0.services)
    }

    /// The requested service tickets, at most 64.
    async fn service_list(&self) -> Vec<RequestedServiceTicket<'_>> {
        self.0
            .service_list
            .iter()
            .map(RequestedServiceTicket)
            .collect()
    }

    /// Of `services`, those with an RC4 ticket.
    async fn weak_services(&self) -> StringNumber<u64> {
        StringNumber(self.0.weak_services)
    }

    /// Services left out of `serviceList`.
    async fn truncated_services(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_services)
    }

    /// The source addresses that received the tickets, at most 64.
    async fn sources(&self) -> Vec<String> {
        self.0.sources.iter().map(ToString::to_string).collect()
    }

    /// The ticket servers, at most 64; one entry per address, port and protocol, with `failures` set to 0.
    async fn servers(&self) -> Vec<AuthServer<'_>> {
        self.0.servers.iter().map(AuthServer).collect()
    }

    /// Servers omitted from `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> NetworkKerberoastingBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `AsRepRoasting` detection.
pub(in crate::graphql::event) struct AsRepRoastingDetail<'a>(
    pub(super) &'a protocol::AsRepRoastingDetail,
);

/// The detail of a `AsRepRoasting` detection.
#[Object]
impl AsRepRoastingDetail<'_> {
    /// The Kerberos realm, if present.
    async fn realm(&self) -> Option<&str> {
        self.0.realm.as_deref()
    }

    /// Distinct accounts with such a reply.
    async fn accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.accounts)
    }

    /// Accounts, at most 64; those with `correctCredentialAt` first, then those with the most failures.
    async fn account_list(&self) -> Vec<AuthAccount<'_>> {
        self.0.account_list.iter().map(AuthAccount).collect()
    }

    /// The encryption types of the replies' encrypted part, each once, as Kerberos numbers them.
    async fn encryption_types(&self) -> &[i32] {
        &self.0.encryption_types
    }

    /// The ticket servers, at most 64; one entry per address, port and protocol, with `failures` set to 0.
    async fn servers(&self) -> Vec<AuthServer<'_>> {
        self.0.servers.iter().map(AuthServer).collect()
    }

    /// Accounts of the realm that the engine saw receive a ticket.
    async fn realm_accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.realm_accounts)
    }

    /// Of them, those that received one without pre-authentication.
    async fn realm_without_preauth(&self) -> StringNumber<u64> {
        StringNumber(self.0.realm_without_preauth)
    }

    /// Accounts omitted from `accountList`.
    async fn truncated_accounts(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_accounts)
    }

    /// Servers omitted from `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> AsRepRoastingBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `RogueIpv6Router` detection.
/// A sender can write another device's address, so an address is no proof of who sent it.
pub(in crate::graphql::event) struct RogueIpv6RouterDetail<'a>(
    pub(super) &'a protocol::RogueIpv6RouterDetail,
);

/// The detail of a `RogueIpv6Router` detection.
/// A sender can write another device's address, so an address is no proof of who sent it.
#[Object]
impl RogueIpv6RouterDetail<'_> {
    /// The router or `DHCPv6` server role.
    async fn role(&self) -> RouterRole {
        self.0.role.into()
    }

    /// The router's or server's link-local address.
    async fn address(&self) -> Option<String> {
        self.0.address.map(|address| address.to_string())
    }

    /// The sender MAC address from the Ethernet header.
    /// Lowercase hexadecimal octets separated by colons.
    async fn mac(&self) -> Option<String> {
        self.0.mac.map(mac_address)
    }

    /// The MAC address from the advertisement's source link-layer address option.
    /// Lowercase hexadecimal octets separated by colons.
    async fn option_mac(&self) -> Option<String> {
        self.0.option_mac.map(mac_address)
    }

    /// The `DHCPv6` server identifier.
    /// Lowercase hexadecimal digits without separators, including leading zero bytes.
    async fn duid(&self) -> Option<String> {
        self.0.duid.as_deref().map(hex)
    }

    /// The network links where the router or server was seen, at most 64.
    async fn segments(&self) -> Vec<SegmentRef<'_>> {
        self.0.segments.iter().map(SegmentRef).collect()
    }

    /// The total number of segments.
    async fn segments_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.segments_total)
    }

    /// Advertised prefixes with their lengths.
    /// Each entry is `<address>/<length>`; the stored address retains bits beyond the length.
    async fn prefixes(&self) -> Vec<String> {
        self.0
            .prefixes
            .iter()
            .map(|(address, length)| format!("{address}/{length}"))
            .collect()
    }

    /// The advertised or handed-out DNS servers, at most 64.
    async fn dns_servers(&self) -> Vec<String> {
        self.0.dns_servers.iter().map(ToString::to_string).collect()
    }

    /// The DNS servers the engine previously knew for this router or server.
    async fn known_dns_servers(&self) -> Vec<String> {
        self.0
            .known_dns_servers
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// The advertisement's M flag.
    async fn managed(&self) -> bool {
        self.0.managed
    }

    /// The advertisement's O flag.
    async fn other_config(&self) -> bool {
        self.0.other_config
    }

    /// The router lifetime in seconds; null if not from an advertisement.
    async fn router_lifetime(&self) -> Option<u16> {
        self.0.router_lifetime
    }

    /// The target of the redirect, if present.
    async fn redirect_target(&self) -> Option<String> {
        self.0.redirect_target.map(|address| address.to_string())
    }

    /// Distinct senders; for Flood.
    async fn senders(&self) -> StringNumber<u64> {
        StringNumber(self.0.senders)
    }

    /// The learned routers and servers for `Learned`, otherwise empty; at most 256.
    async fn learned(&self) -> Vec<LearnedRouter<'_>> {
        self.0.learned.iter().map(LearnedRouter).collect()
    }

    /// The total number of learned routers and servers.
    async fn learned_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.learned_total)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> RogueIpv6RouterBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `Ipv6AddressConflict` detection.
/// A sender can write another device's address, so an address is no proof of who sent it.
pub(in crate::graphql::event) struct Ipv6AddressConflictDetail<'a>(
    pub(super) &'a protocol::Ipv6AddressConflictDetail,
);

/// The detail of a `Ipv6AddressConflict` detection.
/// A sender can write another device's address, so an address is no proof of who sent it.
#[Object]
impl Ipv6AddressConflictDetail<'_> {
    /// The claimed address.
    async fn address(&self) -> String {
        self.0.address.to_string()
    }

    /// The MAC that used it before, if one.
    /// Lowercase hexadecimal octets separated by colons.
    async fn owner_mac(&self) -> Option<String> {
        self.0.owner_mac.map(mac_address)
    }

    /// The claiming MAC; for `ManyClaimants` and `AddressDenial`, the last one that claimed.
    /// Lowercase hexadecimal octets separated by colons.
    async fn claiming_mac(&self) -> String {
        mac_address(self.0.claiming_mac)
    }

    /// All addresses the detection covers, at most 64.
    async fn addresses(&self) -> Vec<String> {
        self.0.addresses.iter().map(ToString::to_string).collect()
    }

    /// The total number of covered addresses.
    async fn addresses_total(&self) -> StringNumber<u64> {
        StringNumber(self.0.addresses_total)
    }

    /// Claims counted against the owner.
    async fn claims(&self) -> StringNumber<u64> {
        StringNumber(self.0.claims)
    }

    /// The owner's claims after the first of them.
    async fn owner_claims_after(&self) -> StringNumber<u64> {
        StringNumber(self.0.owner_claims_after)
    }

    /// The address is that of a known router.
    async fn is_router(&self) -> bool {
        self.0.is_router
    }

    /// The address is that of a known DNS server.
    async fn is_dns_server(&self) -> bool {
        self.0.is_dns_server
    }

    /// A counted advertisement had the Override flag.
    async fn override_seen(&self) -> bool {
        self.0.override_seen
    }

    /// The claiming MAC is in a range reserved for VRRP or HSRP.
    /// Lowercase hexadecimal octets separated by colons.
    async fn virtual_mac(&self) -> bool {
        self.0.virtual_mac
    }

    /// Several networks look like one segment, as when a mirror removes VLAN tags.
    async fn mixed_segment(&self) -> bool {
        self.0.mixed_segment
    }

    /// The network link as seen by the sensor.
    async fn segment(&self) -> SegmentRef<'_> {
        SegmentRef(&self.0.segment)
    }

    /// Why the engine reported this detection.
    async fn basis(&self) -> Ipv6AddressConflictBasis {
        self.0.basis.into()
    }

    /// Reports again something already reported, because it grew, changed or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model dropped by the engine's output limit since the last one sent.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Related IPs omitted because of the related-IP limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// One entry per address, port and authentication protocol.
struct AuthServer<'a>(&'a protocol::AuthServer);

/// One entry per address, port and authentication protocol.
#[Object]
impl AuthServer<'_> {
    /// The server address.
    async fn ip(&self) -> String {
        self.0.ip.to_string()
    }

    /// The server port.
    async fn port(&self) -> u16 {
        self.0.port
    }

    /// The authentication protocol.
    async fn protocol(&self) -> AuthProtocol {
        self.0.protocol.into()
    }

    /// Everything counted at this server came over UDP. A sender can write another device's address, so an address is no proof of who sent it.
    async fn udp(&self) -> bool {
        self.0.udp
    }

    /// The sensor of the latest record counted at this server.
    async fn sensor(&self) -> &str {
        &self.0.sensor
    }

    /// Of the counted failures, those at this server.
    async fn failures(&self) -> StringNumber<u64> {
        StringNumber(self.0.failures)
    }
}

/// An account as written in a record; different name forms are different accounts, even if they may belong to one person.
struct AuthAccount<'a>(&'a protocol::AuthAccount);

/// An account as written in a record; different name forms are different accounts, even if they may belong to one person.
#[Object]
impl AuthAccount<'_> {
    /// The account name as in the record, at most 256 bytes.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// How the record wrote the name.
    async fn form(&self) -> AccountForm {
        self.0.form.into()
    }

    /// The domain or realm, if present; null for a distinguished name.
    async fn domain(&self) -> Option<&str> {
        self.0.domain.as_deref()
    }

    /// Attempts answered with "wrong password".
    async fn wrong_password(&self) -> StringNumber<u64> {
        StringNumber(self.0.wrong_password)
    }

    /// Attempts answered with "account locked".
    async fn locked(&self) -> StringNumber<u64> {
        StringNumber(self.0.locked)
    }

    /// Attempts answered with "no such account".
    async fn unknown(&self) -> StringNumber<u64> {
        StringNumber(self.0.unknown)
    }

    /// The latest attempt counted. Returned as an RFC 3339 time in UTC with nanosecond precision.
    async fn last(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.last)
    }

    /// When a logon with valid credentials was seen; these can be a certificate, not only a password. Returned as an RFC 3339 time in UTC with nanosecond precision.
    async fn correct_credential_at(&self) -> async_graphql::Result<Option<Timestamp>> {
        self.0.correct_credential_at.map(time_of).transpose()
    }

    /// An answer was seen that some servers give only for valid credentials.
    async fn possibly_correct(&self) -> bool {
        self.0.possibly_correct
    }
}

/// A service ticket received by an account.
struct RequestedServiceTicket<'a>(&'a protocol::RequestedServiceTicket);

/// A service ticket received by an account.
#[Object]
impl RequestedServiceTicket<'_> {
    /// The service name (SPN), as in the record.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The ticket encryption type, as Kerberos numbers it; 0 if the record has none.
    async fn encryption_type(&self) -> i32 {
        self.0.encryption_type
    }

    /// When the account first received it, among the tickets counted. Returned as an RFC 3339 time in UTC with nanosecond precision.
    async fn first(&self) -> async_graphql::Result<Timestamp> {
        time_of(self.0.first)
    }
}

/// A router or `DHCPv6` server learned on a network link.
struct LearnedRouter<'a>(&'a protocol::LearnedRouter);

/// A router or `DHCPv6` server learned on a network link.
#[Object]
impl LearnedRouter<'_> {
    /// The router or `DHCPv6` server role.
    async fn role(&self) -> RouterRole {
        self.0.role.into()
    }

    /// The IPv6 address, if known.
    async fn address(&self) -> Option<String> {
        self.0.address.map(|address| address.to_string())
    }

    /// The Ethernet MAC address, if known.
    /// Lowercase hexadecimal octets separated by colons.
    async fn mac(&self) -> Option<String> {
        self.0.mac.map(mac_address)
    }

    /// The `DHCPv6` server identifier, if known.
    /// Lowercase hexadecimal digits without separators, including leading zero bytes.
    async fn duid(&self) -> Option<String> {
        self.0.duid.as_deref().map(hex)
    }

    /// The advertised or handed-out DNS servers.
    async fn dns_servers(&self) -> Vec<String> {
        self.0.dns_servers.iter().map(ToString::to_string).collect()
    }

    /// The network link as seen by the sensor.
    async fn segment(&self) -> SegmentRef<'_> {
        SegmentRef(&self.0.segment)
    }
}

/// A network link as a sensor sees it.
struct SegmentRef<'a>(&'a protocol::SegmentRef);

/// A network link as a sensor sees it.
#[Object]
impl SegmentRef<'_> {
    /// The sensor that sees this link.
    async fn sensor(&self) -> &str {
        &self.0.sensor
    }

    /// The capture input port, as in `DetectionOrigin`.
    async fn input_port(&self) -> &str {
        &self.0.input_port
    }

    /// The capture channel VLAN, as in `DetectionOrigin`.
    async fn channel_vlan(&self) -> Option<u16> {
        self.0.channel_vlan
    }

    /// The VLAN of the traffic itself.
    async fn vlan(&self) -> Option<u16> {
        self.0.vlan
    }
}

/// The authentication protocol of a network record.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::AuthProtocol")]
enum AuthProtocol {
    /// Kerberos authentication.
    Kerberos,
    /// `LdapSimple` authentication.
    LdapSimple,
    /// `LdapNtlm` authentication.
    LdapNtlm,
    /// `HttpNtlm` authentication.
    HttpNtlm,
    /// NTLM authentication over any SMB version.
    SmbNtlm,
}

/// How a record wrote an account name.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::AccountForm")]
enum AccountForm {
    /// A name with or without a domain, such as `DOMAIN\name`, or a Kerberos name and realm.
    Sam,
    /// A name in `name@domain` form.
    Upn,
    /// An LDAP distinguished name, whole in `name`; `domain` is null.
    Dn,
}

/// The role of an IPv6 sender.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RouterRole")]
enum RouterRole {
    /// An IPv6 router.
    Router,
    /// A `DHCPv6` server.
    #[graphql(name = "DHCPV6_SERVER")]
    Dhcpv6Server,
}

/// The reason for a `NetworkPasswordSprayDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::NetworkPasswordSprayBasis")]
enum NetworkPasswordSprayBasis {
    /// Many accounts within minutes.
    Burst,
    /// Many accounts within an hour.
    Hour,
    /// Many accounts within a day.
    Day,
    /// Addresses of one IPv6 /64 counted together.
    Prefix,
    /// Many failures without a known account.
    Unattributed,
    /// Many accounts, but not more than usual for this source; something to check, not an attack.
    HighBaseline,
}

/// The reason for a `NetworkPasswordGuessingDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::NetworkPasswordGuessingBasis")]
enum NetworkPasswordGuessingBasis {
    /// Failures within an hour.
    Hour,
    /// Failures within a day.
    Day,
    /// Names beginning alike but differing in form or domain, counted together; this does not say they are one person.
    NameForms,
    /// One account, from all sources together.
    AllSources,
    /// Further accounts of a source, reported as one.
    Grouped,
}

/// The reason for a `AccountEnumerationDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::AccountEnumerationBasis")]
enum AccountEnumerationBasis {
    /// Names within an hour.
    Hour,
    /// Names within a day.
    Day,
    /// Addresses of one IPv6 /64 counted together.
    Prefix,
    /// Many names, but not more than usual for this source; something to check, not an attack.
    HighBaseline,
}

/// The reason for a `NetworkKerberoastingDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::NetworkKerberoastingBasis")]
enum NetworkKerberoastingBasis {
    /// RC4 tickets for services new to the account.
    WeakTickets,
    /// Tickets for many services new to the account.
    NewServices,
    /// Tickets for many web and database services new to the account, counted apart.
    NewWebAndSqlServices,
    /// Tickets requested by account name instead of service name.
    AccountNames,
    /// A service ticket issued directly in an AS exchange.
    TicketWithoutTgt,
    /// One RC4 ticket for a service whose other tickets use AES.
    SingleWeakTicket,
}

/// The reason for a `AsRepRoastingDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::AsRepRoastingBasis")]
enum AsRepRoastingBasis {
    /// One account.
    Account,
    /// Several accounts from one source.
    Several,
    /// A realm that seems not to require pre-authentication, reported once instead of each account; something to check, not an attack.
    WholeRealm,
}

/// The reason for a `RogueIpv6RouterDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RogueIpv6RouterBasis")]
enum RogueIpv6RouterBasis {
    /// A message of the kind attack tools send.
    ToolLike,
    /// A DNS server new for a known router or server.
    NewDns,
    /// A known router's lifetime keeps changing between zero and nonzero.
    LifetimeFlapping,
    /// An unknown router or server.
    Unknown,
    /// A known router's new prefix or changed M or O flag.
    ContentChanged,
    /// An unknown router that advertises only a prefix.
    LocalOnly,
    /// A suspicious redirect.
    Redirect,
    /// A `DHCPv6` server learned later than the segment's routers.
    LateServer,
    /// Two servers answered one request.
    TwoServers,
    /// Many unknown routers in a short time.
    Flood,
    /// What the engine has learned, for the operator to check; not an attack.
    Learned,
}

/// The reason for a `Ipv6AddressConflictDetail` detection.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::Ipv6AddressConflictBasis")]
enum Ipv6AddressConflictBasis {
    /// Another device keeps claiming the address while the owner claims it too.
    Contested,
    /// Two devices claimed it in turn.
    Alternating,
    /// The address of a router or DNS server moved to another device.
    Taken,
    /// Many MACs claimed one address.
    ManyClaimants,
    /// Checks whether an address is free were answered or repeated by another device, so that hosts give the address up.
    AddressDenial,
}
