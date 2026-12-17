//! Wire-accurate etcd v3 protobuf definitions (`mvccpb` and `etcdserverpb`).
//!
//! Field tags, wire types, and enum values match upstream `etcd` v3.5 / v3.7
//! (`api/mvccpb/kv.proto` and `api/etcdserverpb/rpc.proto`) without requiring
//! `protoc` at build time.

/// `mvccpb` package messages (`KeyValue`, `Event`).
pub mod mvccpb {
    /// Stored key/value entry with MVCC revisions and optional lease ID.
    ///
    /// `key` and `value` are [`bytes::Bytes`] (prost `bytes = "bytes"`): a range or
    /// watch response shares the store's buffers instead of copying each one, and
    /// the encoded wire bytes are identical to the `Vec<u8>` form (both are
    /// length-delimited field 1 / field 5).
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct KeyValue {
        /// Key in bytes. An empty key is not allowed.
        #[prost(bytes = "bytes", tag = "1")]
        pub key: bytes::Bytes,
        /// Revision of last creation on this key.
        #[prost(int64, tag = "2")]
        pub create_revision: i64,
        /// Revision of last modification on this key.
        #[prost(int64, tag = "3")]
        pub mod_revision: i64,
        /// Version of the key. A deletion resets the version to zero and any
        /// modification of the key increases its version.
        #[prost(int64, tag = "4")]
        pub version: i64,
        /// Value held by the key, in bytes.
        #[prost(bytes = "bytes", tag = "5")]
        pub value: bytes::Bytes,
        /// ID of the lease that attached to key (0 if no lease).
        #[prost(int64, tag = "6")]
        pub lease: i64,
    }

    // Two shared `Bytes` handles plus four `i64`s; `Vec` fields were 80 B.
    const _: () = assert!(core::mem::size_of::<KeyValue>() <= 96);

    /// Watch event carrying the mutated key/value and optional previous version.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct Event {
        /// Kind of event (`PUT` = 0, `DELETE` = 1).
        #[prost(enumeration = "event::EventType", tag = "1")]
        pub r#type: i32,
        /// KeyValue for the event. On `DELETE`, `mod_revision` is the deletion
        /// revision and `version`, `create_revision`, `value`, `lease` are zero/empty.
        #[prost(message, optional, tag = "2")]
        pub kv: Option<KeyValue>,
        /// KeyValue before the event occurred (populated when `prev_kv` requested).
        #[prost(message, optional, tag = "3")]
        pub prev_kv: Option<KeyValue>,
    }

    /// Nested enums for [`Event`].
    pub mod event {
        /// Type of MVCC watch event.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum EventType {
            /// Key created or updated.
            Put = 0,
            /// Key deleted.
            Delete = 1,
        }
    }
}

/// Standard `grpc.health.v1` health checking messages.
pub mod grpc_health_v1 {
    /// Request to `/grpc.health.v1.Health/Check`.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct HealthCheckRequest {
        /// Optional service name (empty string = overall server health).
        #[prost(string, tag = "1")]
        pub service: String,
    }

    /// Response from `/grpc.health.v1.Health/Check`.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct HealthCheckResponse {
        /// Serving status (`1` = SERVING, `2` = NOT_SERVING).
        #[prost(enumeration = "health_check_response::ServingStatus", tag = "1")]
        pub status: i32,
    }

    /// Nested enums for [`HealthCheckResponse`].
    pub mod health_check_response {
        /// Standard gRPC health serving status.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum ServingStatus {
            /// Status unknown.
            Unknown = 0,
            /// Service is healthy and serving.
            Serving = 1,
            /// Service is not serving.
            NotServing = 2,
            /// Service name unknown.
            ServiceUnknown = 3,
        }
    }
}

/// `etcdserverpb` package messages (KV, Watch, Lease, Maintenance, Cluster).
pub mod etcdserverpb {
    use super::mvccpb;

    /// Common header attached to every etcd v3 response.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct ResponseHeader {
        /// ID of the cluster which sent the response.
        #[prost(uint64, tag = "1")]
        pub cluster_id: u64,
        /// ID of the member which sent the response.
        #[prost(uint64, tag = "2")]
        pub member_id: u64,
        /// Key-value store revision when the request was applied.
        #[prost(int64, tag = "3")]
        pub revision: i64,
        /// Raft term when the request was applied.
        #[prost(uint64, tag = "4")]
        pub raft_term: u64,
    }

    // ---------------------------------------------------------------------- KV

    /// Request to retrieve keys in `[key, range_end)` or a single key.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct RangeRequest {
        /// First key for the range. If `range_end` is empty, only `key` is read.
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        /// Upper bound on the requested range `[key, range_end)`.
        #[prost(bytes = "vec", tag = "2")]
        pub range_end: Vec<u8>,
        /// Limit on the number of keys returned (0 means unlimited).
        #[prost(int64, tag = "3")]
        pub limit: i64,
        /// Point-in-time store revision to read at (0 means latest).
        #[prost(int64, tag = "4")]
        pub revision: i64,
        /// Order for returned sorted results.
        #[prost(enumeration = "range_request::SortOrder", tag = "5")]
        pub sort_order: i32,
        /// Key-value field to sort by.
        #[prost(enumeration = "range_request::SortTarget", tag = "6")]
        pub sort_target: i32,
        /// Sets the range request to use serializable member-local reads.
        #[prost(bool, tag = "7")]
        pub serializable: bool,
        /// Return only the keys and not the values.
        #[prost(bool, tag = "8")]
        pub keys_only: bool,
        /// Return only the count of the keys in the range.
        #[prost(bool, tag = "9")]
        pub count_only: bool,
        /// Lower bound for returned key mod revisions.
        #[prost(int64, tag = "10")]
        pub min_mod_revision: i64,
        /// Upper bound for returned key mod revisions.
        #[prost(int64, tag = "11")]
        pub max_mod_revision: i64,
        /// Lower bound for returned key create revisions.
        #[prost(int64, tag = "12")]
        pub min_create_revision: i64,
        /// Upper bound for returned key create revisions.
        #[prost(int64, tag = "13")]
        pub max_create_revision: i64,
    }

    /// Nested enums for [`RangeRequest`].
    pub mod range_request {
        /// Sort ordering for range responses.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum SortOrder {
            /// Default key order (no explicit sort).
            None = 0,
            /// Ascending order.
            Ascend = 1,
            /// Descending order.
            Descend = 2,
        }

        /// Target field for sorting range responses.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum SortTarget {
            /// Sort by key bytes.
            Key = 0,
            /// Sort by version.
            Version = 1,
            /// Sort by create revision.
            Create = 2,
            /// Sort by mod revision.
            Mod = 3,
            /// Sort by value bytes.
            Value = 4,
        }
    }

    /// Response to [`RangeRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct RangeResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// List of key-value pairs matched by the range request.
        #[prost(message, repeated, tag = "2")]
        pub kvs: Vec<mvccpb::KeyValue>,
        /// Indicates if there are more keys to return in the requested range.
        #[prost(bool, tag = "3")]
        pub more: bool,
        /// Number of keys within the range when requested.
        #[prost(int64, tag = "4")]
        pub count: i64,
    }

    /// Request to put a key into the key-value store.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct PutRequest {
        /// Key in bytes to put.
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        /// Value in bytes to associate with the key.
        #[prost(bytes = "vec", tag = "2")]
        pub value: Vec<u8>,
        /// Lease ID to associate with the key (0 means no lease).
        #[prost(int64, tag = "3")]
        pub lease: i64,
        /// If set, returns the previous key-value pair before the put.
        #[prost(bool, tag = "4")]
        pub prev_kv: bool,
        /// If set, updates the key using its current value.
        #[prost(bool, tag = "5")]
        pub ignore_value: bool,
        /// If set, updates the key using its current lease.
        #[prost(bool, tag = "6")]
        pub ignore_lease: bool,
    }

    /// Response to [`PutRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct PutResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Previous key-value pair when `prev_kv` was set.
        #[prost(message, optional, tag = "2")]
        pub prev_kv: Option<mvccpb::KeyValue>,
    }

    /// Request to delete a key or range of keys `[key, range_end)`.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct DeleteRangeRequest {
        /// First key to delete in the range.
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        /// Upper bound on the range to delete (empty for single key).
        #[prost(bytes = "vec", tag = "2")]
        pub range_end: Vec<u8>,
        /// If set, returns the deleted key-value pairs.
        #[prost(bool, tag = "3")]
        pub prev_kv: bool,
    }

    /// Response to [`DeleteRangeRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct DeleteRangeResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Number of keys deleted by the delete range request.
        #[prost(int64, tag = "2")]
        pub deleted: i64,
        /// Previous key-value pairs deleted when `prev_kv` was set.
        #[prost(message, repeated, tag = "3")]
        pub prev_kvs: Vec<mvccpb::KeyValue>,
    }

    /// Single operation inside a [`TxnRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct RequestOp {
        /// Operation variant.
        #[prost(oneof = "request_op::Request", tags = "1, 2, 3, 4")]
        pub request: Option<request_op::Request>,
    }

    /// Nested oneof for [`RequestOp`].
    pub mod request_op {
        use super::{DeleteRangeRequest, PutRequest, RangeRequest, TxnRequest};

        /// Request operation union.
        #[derive(Clone, PartialEq, Eq, prost::Oneof)]
        pub enum Request {
            /// Range query.
            #[prost(message, tag = "1")]
            RequestRange(RangeRequest),
            /// Put mutation.
            #[prost(message, tag = "2")]
            RequestPut(PutRequest),
            /// DeleteRange mutation.
            #[prost(message, tag = "3")]
            RequestDeleteRange(DeleteRangeRequest),
            /// Nested transaction (boxed to keep stack frame small).
            #[prost(message, tag = "4")]
            RequestTxn(Box<TxnRequest>),
        }
    }

    /// Single response inside a [`TxnResponse`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct ResponseOp {
        /// Response variant.
        #[prost(oneof = "response_op::Response", tags = "1, 2, 3, 4")]
        pub response: Option<response_op::Response>,
    }

    /// Nested oneof for [`ResponseOp`].
    pub mod response_op {
        use super::{DeleteRangeResponse, PutResponse, RangeResponse, TxnResponse};

        /// Response operation union.
        #[derive(Clone, PartialEq, Eq, prost::Oneof)]
        pub enum Response {
            /// Range result.
            #[prost(message, tag = "1")]
            ResponseRange(RangeResponse),
            /// Put result.
            #[prost(message, tag = "2")]
            ResponsePut(PutResponse),
            /// DeleteRange result.
            #[prost(message, tag = "3")]
            ResponseDeleteRange(DeleteRangeResponse),
            /// Nested transaction result.
            #[prost(message, tag = "4")]
            ResponseTxn(Box<TxnResponse>),
        }
    }

    /// Predicate evaluated in a [`TxnRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct Compare {
        /// Logical comparison operation.
        #[prost(enumeration = "compare::CompareResult", tag = "1")]
        pub result: i32,
        /// Key-value field to inspect.
        #[prost(enumeration = "compare::CompareTarget", tag = "2")]
        pub target: i32,
        /// Key (or range start) to compare.
        #[prost(bytes = "vec", tag = "3")]
        pub key: Vec<u8>,
        /// Target value to compare against.
        #[prost(oneof = "compare::TargetUnion", tags = "4, 5, 6, 7, 8")]
        pub target_union: Option<compare::TargetUnion>,
        /// Optional range end `[key, range_end)` (wire tag 64 in etcd `rpc.proto`).
        #[prost(bytes = "vec", tag = "64")]
        pub range_end: Vec<u8>,
    }

    /// Nested enums and oneof for [`Compare`].
    pub mod compare {
        /// Comparison operator (`kv_field <op> target`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum CompareResult {
            /// Equal (`==`).
            Equal = 0,
            /// Greater than (`>`).
            Greater = 1,
            /// Less than (`<`).
            Less = 2,
            /// Not equal (`!=`).
            NotEqual = 3,
        }

        /// Field of `KeyValue` to compare.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum CompareTarget {
            /// Compare key version.
            Version = 0,
            /// Compare create revision.
            Create = 1,
            /// Compare mod revision.
            Mod = 2,
            /// Compare value bytes.
            Value = 3,
            /// Compare lease ID.
            Lease = 4,
        }

        /// Target operand union.
        #[derive(Clone, PartialEq, Eq, prost::Oneof)]
        pub enum TargetUnion {
            /// Expected version.
            #[prost(int64, tag = "4")]
            Version(i64),
            /// Expected create revision.
            #[prost(int64, tag = "5")]
            CreateRevision(i64),
            /// Expected mod revision.
            #[prost(int64, tag = "6")]
            ModRevision(i64),
            /// Expected value bytes.
            #[prost(bytes, tag = "7")]
            Value(Vec<u8>),
            /// Expected lease ID.
            #[prost(int64, tag = "8")]
            Lease(i64),
        }
    }

    /// Atomic compare-and-branch transaction request.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct TxnRequest {
        /// Predicates that must all evaluate to true for `success` to run.
        #[prost(message, repeated, tag = "1")]
        pub compare: Vec<Compare>,
        /// Operations applied if all compares evaluate to true.
        #[prost(message, repeated, tag = "2")]
        pub success: Vec<RequestOp>,
        /// Operations applied if any compare evaluates to false.
        #[prost(message, repeated, tag = "3")]
        pub failure: Vec<RequestOp>,
    }

    /// Response to [`TxnRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct TxnResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// `true` if all compares succeeded and `success` ran; `false` if `failure` ran.
        #[prost(bool, tag = "2")]
        pub succeeded: bool,
        /// Ordered responses for the executed branch.
        #[prost(message, repeated, tag = "3")]
        pub responses: Vec<ResponseOp>,
    }

    /// Request to compact MVCC history up to `revision`.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct CompactionRequest {
        /// Revision to compact up to.
        #[prost(int64, tag = "1")]
        pub revision: i64,
        /// Wait until compaction is physically applied before returning.
        #[prost(bool, tag = "2")]
        pub physical: bool,
    }

    /// Response to [`CompactionRequest`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct CompactionResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
    }

    // ------------------------------------------------------------------- Watch

    /// Bidirectional watch stream request.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct WatchRequest {
        /// Create, cancel, or progress request.
        #[prost(oneof = "watch_request::RequestUnion", tags = "1, 2, 3")]
        pub request_union: Option<watch_request::RequestUnion>,
    }

    /// Nested oneof for [`WatchRequest`].
    pub mod watch_request {
        use super::{WatchCancelRequest, WatchCreateRequest, WatchProgressRequest};

        /// Watch stream control message union.
        #[derive(Clone, PartialEq, Eq, prost::Oneof)]
        pub enum RequestUnion {
            /// Create a new watcher on this stream.
            #[prost(message, tag = "1")]
            CreateRequest(WatchCreateRequest),
            /// Cancel an existing watcher on this stream.
            #[prost(message, tag = "2")]
            CancelRequest(WatchCancelRequest),
            /// Request an immediate progress notification.
            #[prost(message, tag = "3")]
            ProgressRequest(WatchProgressRequest),
        }
    }

    /// Request to create a watcher on a watch stream.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct WatchCreateRequest {
        /// Key (or range start) to watch.
        #[prost(bytes = "vec", tag = "1")]
        pub key: Vec<u8>,
        /// Range end `[key, range_end)` (empty for single key).
        #[prost(bytes = "vec", tag = "2")]
        pub range_end: Vec<u8>,
        /// Inclusive revision to watch from (0 means watch future events after head).
        #[prost(int64, tag = "3")]
        pub start_revision: i64,
        /// Enable periodic progress notifications with empty `events`.
        #[prost(bool, tag = "4")]
        pub progress_notify: bool,
        /// Event filters (`NOPUT` = 0, `NODELETE` = 1).
        #[prost(enumeration = "watch_create_request::FilterType", repeated, tag = "5")]
        pub filters: Vec<i32>,
        /// Include previous key-value in emitted watch events.
        #[prost(bool, tag = "6")]
        pub prev_kv: bool,
        /// Optional caller-provided watch ID (0 for server auto-assignment).
        #[prost(int64, tag = "7")]
        pub watch_id: i64,
        /// Enable response fragmentation for large event batches.
        #[prost(bool, tag = "8")]
        pub fragment: bool,
    }

    /// Nested enums for [`WatchCreateRequest`].
    pub mod watch_create_request {
        /// Event filter for watch streams.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum FilterType {
            /// Suppress `PUT` events.
            Noput = 0,
            /// Suppress `DELETE` events.
            Nodelete = 1,
        }
    }

    /// Request to cancel a watcher on a watch stream.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct WatchCancelRequest {
        /// Watch ID to cancel.
        #[prost(int64, tag = "1")]
        pub watch_id: i64,
    }

    /// Request an immediate progress notification on a watch stream.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct WatchProgressRequest {}

    /// Server message emitted on a watch stream.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct WatchResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Watch ID this response applies to.
        #[prost(int64, tag = "2")]
        pub watch_id: i64,
        /// `true` if this response confirms creation of a watcher.
        #[prost(bool, tag = "3")]
        pub created: bool,
        /// `true` if this response confirms cancellation of a watcher.
        #[prost(bool, tag = "4")]
        pub canceled: bool,
        /// Non-zero when canceled due to compaction or slow-consumer eviction.
        #[prost(int64, tag = "5")]
        pub compact_revision: i64,
        /// Optional human-readable reason for cancellation.
        #[prost(string, tag = "6")]
        pub cancel_reason: String,
        /// `true` if additional fragmented responses follow for this revision.
        #[prost(bool, tag = "7")]
        pub fragment: bool,
        /// Watch events (wire tag 11 in etcd `rpc.proto`).
        #[prost(message, repeated, tag = "11")]
        pub events: Vec<mvccpb::Event>,
    }

    // ------------------------------------------------------------------- Lease

    /// Request to grant a new lease.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseGrantRequest {
        /// Advisory time-to-live in seconds.
        #[prost(int64, tag = "1")]
        pub ttl: i64,
        /// Requested lease ID (0 for server auto-generation).
        #[prost(int64, tag = "2")]
        pub id: i64,
    }

    /// Response to [`LeaseGrantRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct LeaseGrantResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Assigned lease ID.
        #[prost(int64, tag = "2")]
        pub id: i64,
        /// Granted TTL in seconds.
        #[prost(int64, tag = "3")]
        pub ttl: i64,
        /// Legacy error field (empty on success).
        #[prost(string, tag = "4")]
        pub error: String,
    }

    /// Request to revoke a lease and delete all keys attached to it.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseRevokeRequest {
        /// Lease ID to revoke.
        #[prost(int64, tag = "1")]
        pub id: i64,
    }

    /// Response to [`LeaseRevokeRequest`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseRevokeResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
    }

    /// Streaming keep-alive request for a lease.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseKeepAliveRequest {
        /// Lease ID to renew.
        #[prost(int64, tag = "1")]
        pub id: i64,
    }

    /// Streaming keep-alive response for a lease.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseKeepAliveResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Lease ID that was renewed.
        #[prost(int64, tag = "2")]
        pub id: i64,
        /// New remaining TTL in seconds (0 if lease expired or not found).
        #[prost(int64, tag = "3")]
        pub ttl: i64,
    }

    /// Request to query remaining TTL and optionally attached keys of a lease.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseTimeToLiveRequest {
        /// Lease ID to inspect.
        #[prost(int64, tag = "1")]
        pub id: i64,
        /// If `true`, return all keys attached to this lease.
        #[prost(bool, tag = "2")]
        pub keys: bool,
    }

    /// Response to [`LeaseTimeToLiveRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct LeaseTimeToLiveResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Lease ID.
        #[prost(int64, tag = "2")]
        pub id: i64,
        /// Remaining TTL in seconds (`-1` if the lease is expired or not found).
        #[prost(int64, tag = "3")]
        pub ttl: i64,
        /// Originally granted TTL in seconds.
        #[prost(int64, tag = "4")]
        pub granted_ttl: i64,
        /// Keys currently attached to the lease (populated when `keys` was true).
        #[prost(bytes = "vec", repeated, tag = "5")]
        pub keys: Vec<Vec<u8>>,
    }

    /// Request to list all active leases.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseLeasesRequest {}

    /// Single lease entry returned by [`LeaseLeasesResponse`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct LeaseStatus {
        /// Active lease ID.
        #[prost(int64, tag = "1")]
        pub id: i64,
    }

    /// Response to [`LeaseLeasesRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct LeaseLeasesResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Active leases.
        #[prost(message, repeated, tag = "2")]
        pub leases: Vec<LeaseStatus>,
    }

    // ------------------------------------------------------------- Maintenance

    /// Alarm kind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
    #[repr(i32)]
    pub enum AlarmType {
        /// Default, no alarm.
        None = 0,
        /// Space quota exceeded.
        Nospace = 1,
        /// Store corruption detected.
        Corrupt = 2,
    }

    /// Active alarm associated with a member.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct AlarmMember {
        /// Member ID raising the alarm.
        #[prost(uint64, tag = "1")]
        pub member_id: u64,
        /// Alarm type.
        #[prost(enumeration = "AlarmType", tag = "2")]
        pub alarm: i32,
    }

    /// Request to get, activate, or deactivate alarms.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct AlarmRequest {
        /// Requested alarm action.
        #[prost(enumeration = "alarm_request::AlarmAction", tag = "1")]
        pub action: i32,
        /// Target member ID (0 for all).
        #[prost(uint64, tag = "2")]
        pub member_id: u64,
        /// Alarm type.
        #[prost(enumeration = "AlarmType", tag = "3")]
        pub alarm: i32,
    }

    /// Nested enums for [`AlarmRequest`].
    pub mod alarm_request {
        /// Action for [`super::AlarmRequest`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
        #[repr(i32)]
        pub enum AlarmAction {
            /// List active alarms.
            Get = 0,
            /// Activate an alarm.
            Activate = 1,
            /// Deactivate an alarm.
            Deactivate = 2,
        }
    }

    /// Response to [`AlarmRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct AlarmResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Active alarms.
        #[prost(message, repeated, tag = "2")]
        pub alarms: Vec<AlarmMember>,
    }

    /// Request for member status.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct StatusRequest {}

    /// Response to [`StatusRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct StatusResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Reported etcd server version (e.g. `"3.7.3"`).
        #[prost(string, tag = "2")]
        pub version: String,
        /// Approximate physical size of the backend database in bytes.
        #[prost(int64, tag = "3")]
        pub db_size: i64,
        /// Member ID of the current leader.
        #[prost(uint64, tag = "4")]
        pub leader: u64,
        /// Current Raft index.
        #[prost(uint64, tag = "5")]
        pub raft_index: u64,
        /// Current Raft term.
        #[prost(uint64, tag = "6")]
        pub raft_term: u64,
        /// Current applied Raft index.
        #[prost(uint64, tag = "7")]
        pub raft_applied_index: u64,
        /// Active server errors (empty when healthy).
        #[prost(string, repeated, tag = "8")]
        pub errors: Vec<String>,
        /// Approximate logical size in use in bytes.
        #[prost(int64, tag = "9")]
        pub db_size_in_use: i64,
        /// Whether this member is a Raft learner.
        #[prost(bool, tag = "10")]
        pub is_learner: bool,
        /// Reported storage schema version (e.g. `"3.7.0"`).
        #[prost(string, tag = "11")]
        pub storage_version: String,
        /// Configured backend quota in bytes.
        #[prost(int64, tag = "12")]
        pub db_size_quota: i64,
    }

    /// Request to defragment backend storage.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct DefragmentRequest {}

    /// Response to [`DefragmentRequest`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct DefragmentResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
    }

    /// Request to hash the entire store.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct HashRequest {}

    /// Response to [`HashRequest`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct HashResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Deterministic 32-bit hash of the store.
        #[prost(uint32, tag = "2")]
        pub hash: u32,
    }

    /// Request to stream a full bbolt snapshot (`/etcdserverpb.Maintenance/Snapshot`).
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct SnapshotRequest {}

    /// One chunk of a streamed bbolt snapshot (`/etcdserverpb.Maintenance/Snapshot`).
    ///
    /// Wire-compatible with upstream `etcdserverpb.SnapshotResponse`: `blob` carries
    /// raw bbolt pages (`0..pgid`, without the 32-byte SHA-256 trailer, which
    /// `etcdctl snapshot save` computes and appends itself), and `remaining_bytes`
    /// reaches `0` on the final message.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct SnapshotResponse {
        /// Response header (populated on the first chunk; optional thereafter).
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Number of snapshot bytes remaining after this chunk (`0` on the final chunk).
        #[prost(uint64, tag = "2")]
        pub remaining_bytes: u64,
        /// Next contiguous chunk of raw bbolt database bytes.
        #[prost(bytes = "bytes", tag = "3")]
        pub blob: bytes::Bytes,
    }

    /// Request to hash the MVCC key-value store at `revision`.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct HashKvRequest {
        /// Revision to hash at (0 means current revision).
        #[prost(int64, tag = "1")]
        pub revision: i64,
    }

    /// Response to [`HashKvRequest`].
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct HashKvResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Deterministic 32-bit hash of the key-value state at `revision`.
        #[prost(uint32, tag = "2")]
        pub hash: u32,
        /// Current compacted revision.
        #[prost(int64, tag = "3")]
        pub compact_revision: i64,
        /// Revision at which `hash` was computed (etcd v3.6+).
        #[prost(int64, tag = "4")]
        pub hash_revision: i64,
    }

    // ----------------------------------------------------------------- Cluster

    /// Cluster member descriptor.
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct Member {
        /// Member ID.
        #[prost(uint64, tag = "1")]
        pub id: u64,
        /// Human-readable member name.
        #[prost(string, tag = "2")]
        pub name: String,
        /// Peer URLs advertised by this member.
        #[prost(string, repeated, tag = "3")]
        pub peer_urls: Vec<String>,
        /// Client URLs advertised by this member.
        #[prost(string, repeated, tag = "4")]
        pub client_urls: Vec<String>,
        /// Whether this member is a Raft learner.
        #[prost(bool, tag = "5")]
        pub is_learner: bool,
    }

    /// Request to list cluster members.
    #[derive(Clone, Copy, PartialEq, Eq, prost::Message)]
    pub struct MemberListRequest {
        /// Wait for linearizable read barrier before listing members.
        #[prost(bool, tag = "1")]
        pub linearizable: bool,
    }

    /// Response to [`MemberListRequest`].
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub struct MemberListResponse {
        /// Response header.
        #[prost(message, optional, tag = "1")]
        pub header: Option<ResponseHeader>,
        /// Cluster members.
        #[prost(message, repeated, tag = "2")]
        pub members: Vec<Member>,
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::etcdserverpb::{HashKvResponse, StatusResponse};

    #[test]
    fn status_response_golden_wire_tags_match_upstream_rpc_proto() {
        // Upstream etcd `api/etcdserverpb/rpc.proto` StatusResponse fields 7..12:
        //   7  uint64 raftAppliedIndex -> tag byte (7 << 3) | 0  = 0x38
        //   8  repeated string errors  -> tag byte (8 << 3) | 2  = 0x42
        //   9  int64 dbSizeInUse       -> tag byte (9 << 3) | 0  = 0x48
        //   10 bool isLearner          -> tag byte (10 << 3) | 0 = 0x50
        //   11 string storageVersion   -> tag byte (11 << 3) | 2 = 0x5a
        //   12 int64 dbSizeQuota       -> tag byte (12 << 3) | 0 = 0x60
        let msg = StatusResponse {
            header: None,
            version: String::new(),
            db_size: 0,
            leader: 0,
            raft_index: 0,
            raft_term: 0,
            raft_applied_index: 42,
            errors: vec!["e".to_owned()],
            db_size_in_use: 99,
            is_learner: true,
            storage_version: "3.7.0".to_owned(),
            db_size_quota: 120,
        };
        let encoded = msg.encode_to_vec();
        let expected: Vec<u8> = vec![
            0x38, 42, // tag 7 (varint): raft_applied_index = 42
            0x42, 1, b'e', // tag 8 (len-delim): errors = ["e"]
            0x48, 99, // tag 9 (varint): db_size_in_use = 99
            0x50, 1, // tag 10 (varint): is_learner = true
            0x5a, 5, b'3', b'.', b'7', b'.', b'0', // tag 11 (len-delim): storage_version
            0x60, 120, // tag 12 (varint): db_size_quota = 120
        ];
        assert_eq!(encoded, expected);
        let decoded = StatusResponse::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn hash_kv_response_golden_wire_tag_4_hash_revision() {
        let msg = HashKvResponse {
            header: None,
            hash: 7,
            compact_revision: 11,
            hash_revision: 19,
        };
        let encoded = msg.encode_to_vec();
        let expected: Vec<u8> = vec![
            0x10, 7, // tag 2 (varint): hash = 7
            0x18, 11, // tag 3 (varint): compact_revision = 11
            0x20, 19, // tag 4 (varint): hash_revision = 19
        ];
        assert_eq!(encoded, expected);
        let decoded = HashKvResponse::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, msg);
    }
}
