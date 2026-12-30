//! Stored SMB file detection evidence exposed in GraphQL.

use async_graphql::{Enum, Object, SimpleObject, StringNumber};
use review_protocol::types as protocol;

use super::account_ipv6::AuthAccount;

/// The detail of a `RemoteFileEncryption` detection. File and byte counts cover the event's window;
/// list limits and field relationships are producer obligations. Here and in `servers`, most files
/// first counts lost files.
pub(in crate::graphql::event) struct RemoteFileEncryptionDetail<'a>(
    pub(super) &'a protocol::RemoteFileEncryptionDetail,
);

/// The detail of a `RemoteFileEncryption` detection. File and byte counts cover the event's window;
/// list limits and field relationships are producer obligations. Here and in `servers`, most files
/// first counts lost files.
#[Object]
impl RemoteFileEncryptionDetail<'_> {
    /// Every basis met, each once, in enum order. `HIGH_BASELINE` always stands alone.
    async fn bases(&self) -> Vec<RemoteFileEncryptionBasis> {
        self.0.bases.iter().map(|&basis| basis.into()).collect()
    }

    /// Distinct files that were there before and were renamed, deleted or had
    /// content overwritten or cut off.
    async fn lost_files(&self) -> StringNumber<u64> {
        StringNumber(self.0.lost_files)
    }

    /// The number judged for each of `bases`, in the same order. With
    /// `HIGH_BASELINE`, instead names the bases that would have been met without
    /// the usual level, in enum order; `usualLevel` belongs to the first of those.
    /// A count covers its basis's time span and can be smaller than `lostFiles`, which covers the
    /// event's window. Which files count depends on the basis.
    async fn counts(&self) -> Vec<RemoteFileEncryptionCount> {
        self.0
            .counts
            .iter()
            .map(|&(basis, count)| RemoteFileEncryptionCount {
                basis: basis.into(),
                count: StringNumber(count),
            })
            .collect()
    }

    /// Files newly created and still there.
    async fn written_files(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_files)
    }

    /// Servers, most files first, at most 64.
    async fn servers(&self) -> Vec<SmbServer<'_>> {
        self.0.servers.iter().map(SmbServer).collect()
    }

    /// Sources, most files first, at most 16.
    async fn sources(&self) -> Vec<String> {
        self.0.sources.iter().map(ToString::to_string).collect()
    }

    /// Share paths as in the record, most files first, at most 16.
    async fn shares(&self) -> &[String] {
        &self.0.shares
    }

    /// `SAME_NEW_SUFFIX` only: the suffix the files got, as one of them has it.
    async fn new_suffix(&self) -> Option<&str> {
        self.0.new_suffix.as_deref()
    }

    /// Some of the files, at most 16.
    async fn examples(&self) -> Vec<RenamedFile<'_>> {
        self.0.examples.iter().map(RenamedFile).collect()
    }

    /// Bytes the sources read from files of the shares.
    async fn read_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.read_bytes)
    }

    /// Bytes the sources wrote to files of the shares.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }

    /// The highest count the engine takes as usual here, for the first of
    /// `bases`; for `HIGH_BASELINE`, for the first basis in `counts`. Null
    /// when the engine has no usual level.
    async fn usual_level(&self) -> Option<StringNumber<u64>> {
        self.0.usual_level.map(StringNumber)
    }

    /// Days on which `usualLevel` rests.
    async fn history_days(&self) -> StringNumber<u32> {
        StringNumber(self.0.history_days)
    }

    /// The account with most lost files, counted as in `lostFiles`; null
    /// when the records show none. Only `name`, `form`, `domain` and `last`
    /// (when last seen) are filled. Counts are 0, `correctCredentialAt` is
    /// null and `possiblyCorrect` is false.
    /// None of these values says anything about the account's logons.
    async fn account(&self) -> Option<AuthAccount<'_>> {
        self.0.account.as_ref().map(AuthAccount)
    }

    /// Servers left out of `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// This reports again something already reported, because it grew or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model at this site that the engine's output limit
    /// dropped since the last one it sent for them.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Addresses left out of `relatedIps` because of its limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// The detail of a `CredentialStoreRead` detection. File and byte counts cover the event's window;
/// list limits are producer obligations. Here and in `servers`, most files first counts files read
/// or written.
pub(in crate::graphql::event) struct CredentialStoreReadDetail<'a>(
    pub(super) &'a protocol::CredentialStoreReadDetail,
);

/// The detail of a `CredentialStoreRead` detection. File and byte counts cover the event's window;
/// list limits are producer obligations. Here and in `servers`, most files first counts files read
/// or written.
#[Object]
impl CredentialStoreReadDetail<'_> {
    /// Servers, most files first, at most 64.
    async fn servers(&self) -> Vec<SmbServer<'_>> {
        self.0.servers.iter().map(SmbServer).collect()
    }

    /// The share path of the latest file counted; empty if unknown or no file was counted.
    async fn share(&self) -> &str {
        &self.0.share
    }

    /// Names with paths inside the share, at most 16; empty for a registry save alone.
    async fn files(&self) -> &[String] {
        &self.0.files
    }

    /// Saving registry keys was requested; records show neither which key nor
    /// whether the request was accepted.
    async fn registry_save(&self) -> bool {
        self.0.registry_save
    }

    /// Bytes read from the files counted.
    async fn read_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.read_bytes)
    }

    /// Bytes written to the files counted.
    async fn written_bytes(&self) -> StringNumber<u64> {
        StringNumber(self.0.written_bytes)
    }

    /// The account of the latest record counted; null when the records show
    /// none. Only `name`, `form`, `domain` and `last` (when last seen) are filled.
    /// Counts are 0, `correctCredentialAt` is null and `possiblyCorrect` is false.
    /// None of these values says anything about the account's logons.
    async fn account(&self) -> Option<AuthAccount<'_>> {
        self.0.account.as_ref().map(AuthAccount)
    }

    /// Earlier days on which the engine saw this source do the same with this server.
    async fn previous_days(&self) -> StringNumber<u32> {
        StringNumber(self.0.previous_days)
    }

    /// Servers left out of `servers`.
    async fn truncated_servers(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_servers)
    }

    /// This reports again something already reported, because it grew or went on.
    async fn repeated(&self) -> bool {
        self.0.repeated
    }

    /// Detections of this model at this site that the engine's output limit
    /// dropped since the last one it sent for them.
    async fn suppressed_detections(&self) -> StringNumber<u64> {
        StringNumber(self.0.suppressed_detections)
    }

    /// Addresses left out of `relatedIps` because of its limit.
    async fn truncated_related_ips(&self) -> StringNumber<u64> {
        StringNumber(self.0.truncated_related_ips)
    }
}

/// One entry per SMB server address.
struct SmbServer<'a>(&'a protocol::SmbServer);

/// One entry per SMB server address.
#[Object]
impl SmbServer<'_> {
    /// The server address.
    async fn address(&self) -> String {
        self.0.address.to_string()
    }

    /// Of the files counted, those at this server: lost files in
    /// `RemoteFileEncryptionDetail`, files read or written in `CredentialStoreReadDetail`.
    async fn files(&self) -> StringNumber<u64> {
        StringNumber(self.0.files)
    }

    /// The sensor of the latest record counted at this server.
    async fn sensor(&self) -> &str {
        &self.0.sensor
    }
}

/// A file used as an example in a `RemoteFileEncryptionDetail`.
struct RenamedFile<'a>(&'a protocol::RenamedFile);

/// A file used as an example in a `RemoteFileEncryptionDetail`.
#[Object]
impl RenamedFile<'_> {
    /// The share path, as in `RemoteFileEncryptionDetail.shares`.
    async fn share(&self) -> &str {
        &self.0.share
    }

    /// The name with its path inside the share, as in the record.
    async fn name(&self) -> &str {
        &self.0.name
    }

    /// The new name, or that of the file written in its place; null if the
    /// name stayed or no new name is known.
    async fn new_name(&self) -> Option<&str> {
        self.0.new_name.as_deref()
    }
}

/// The basis of a `RemoteFileEncryptionDetail`. A file is rewritten when its content was
/// overwritten or cut off, or it is gone and another file was newly written. Each value says what
/// its count counts.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[graphql(remote = "protocol::RemoteFileEncryptionBasis")]
enum RemoteFileEncryptionBasis {
    /// One source rewrote many files within minutes; counts rewritten files.
    Burst,
    /// One source rewrote many files within an hour; counts rewritten files.
    Hour,
    /// One source rewrote many files within a day; counts rewritten files.
    Day,
    /// One source made many files disappear or change within a day, rewritten
    /// or not; counts lost files. This can be moving or deleting and does not
    /// say that they were encrypted.
    Mass,
    /// Many files got the same new suffix; counts files with it.
    SameNewSuffix,
    /// Several sources together rewrote many files of one share; counts rewritten files.
    Server,
    /// One source read and overwrote several very large files; counts those files.
    HugeFiles,
    /// Many files, but not more than usual for this source and share; something
    /// to check, not an attack. Stands alone in `bases`; `counts` instead lists
    /// the bases that would have been met without the usual level, in enum
    /// order, and `usualLevel` belongs to the first of those.
    HighBaseline,
}

/// One basis and its stored count.
#[derive(SimpleObject)]
struct RemoteFileEncryptionCount {
    /// The basis whose files were counted.
    basis: RemoteFileEncryptionBasis,
    /// The number of files counted for this basis over its time span.
    count: StringNumber<u64>,
}
