//! Multi-candidate fault-injected leader election fencing suite
//! (`dst_lease_fencing` equivalent against the real [`LeaseElector`]).
//!
//! Exercises 3 concurrent [`LeaseElector`] candidates sharing a CAS-enforcing
//! simulated Kubernetes API server under:
//! * Independent per-candidate monotonic clock offsets + chaotic NTP wall-clock jumps (`±2 * leaseDuration`).
//! * Simulated RPC latencies, network stalls / blackholes, and asymmetric partitions
//!   (`CommittedThenError` ambiguous writes where server commits but reply is dropped).
//! * Concurrent CAS `409 Conflict` / `AlreadyExists` races.
//! * Pre-expiry monotonic write-gate revocation (`renew_deadline < lease_duration`).
//! * Simulated post-gate stop-the-world pauses issuing stale-token writes rejected
//!   by server-side fencing token validation.
//!
//! Verifies EVERY `dst_lease_fencing` safety & coverage invariant:
//! 1. **Zero overlapping leadership tenures** in global time (no split brain).
//! 2. **Fenced writes issued only inside issuer's valid tenure** (monotonic gate).
//! 3. **Accepted fencing tokens never go backwards** and strictly one holder per token.
//! 4. **Positive coverage** proving elections, handovers, CAS conflicts, NTP wall-clock
//!    jumps, ambiguous write resolutions, monotonic gate step-downs, and stale-write
//!    rejections all occurred.

#![allow(clippy::cast_possible_truncation)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rk_api_meta::{GroupResource, MicroTime, Status};
use rk_client_api::mock::MockWatchStream;
use rk_client_api::{
    ClientError, CollectionRef, ContentFormat, CreateOptions, DeleteCollectionOptions,
    DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody, GetOptions, ListOptions,
    ListResult, ObjectRef, PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject,
    RkClient, Subresource, UpdateOptions, WatchOptions, watch_typed_mapped,
};
use rk_controller_runtime::{
    ControllerError, ControllerErrorKind, ElectionStep, FencedWriteClient, FencedWriteSink,
    FencingToken, LeaderElectionConfig, LeaseElector, LeaseResource, LiveWriteSink,
    ManualRuntimeClock, RuntimeClock, WriteSink,
};

const LEASE_DURATION: Duration = Duration::from_secs(15);
const RENEW_DEADLINE: Duration = Duration::from_secs(10);
const RETRY_PERIOD: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
struct Tenure {
    holder: String,
    token: i32,
    start_tick: u64,
    end_tick: u64,
}

#[derive(Default)]
struct ServerState {
    next_rv: u64,
    next_uid: u64,
    lease: Option<LeaseResource>,
    /// Per-candidate fault mode: normal, slow_ms, drop_reply_after_commit, partition.
    faults: BTreeMap<String, CandidateFault>,
    /// Ground-truth global tenures recorded from local deadlines converted to global time.
    tenures: Vec<Tenure>,
    /// Accepted fenced writes `(lease_transitions, acquire_time, holder)`.
    accepted_writes: Vec<(i32, MicroTime, String)>,
    /// Coverage counters.
    cas_conflicts: u64,
    ambiguous_writes: u64,
    ambiguous_resolved: u64,
    stale_writes_rejected: u64,
    gate_step_downs: u64,
    ntp_jumps: u64,
    wall_vs_mono_prevented: u64,
    update_calls: u64,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
enum CandidateFault {
    #[default]
    Normal,
    /// Server commits the write, then returns a timeout error (asymmetric partition).
    CommitThenTimeout,
    /// Requests fail immediately with 503 Unavailable (isolated from API server).
    Partitioned,
    /// Server does NOT commit the write, and returns a timeout error (lost before commit).
    DropBeforeCommitThenTimeout,
    /// Server drops the write before commit, mutates an unrelated annotation
    /// bumping `resourceVersion` while keeping `spec` unchanged, then times out.
    DropBeforeCommitWithAnnotationBumpThenTimeout,
    /// Server commits the write, returns a timeout error, AND fails the next
    /// recovery GET once before returning to Normal.
    CommitThenTimeoutAndFailRecoveryGet,
    /// Fails the next GET once with 503 Unavailable, then resets to Normal.
    FailNextGetOnce,
    /// Server shortens `spec.leaseDurationSeconds` to the given value on write.
    ShortenLeaseDurationTo(i32),
    /// Server commits CREATE (uid-1), immediately deletes and recreates the Lease
    /// with identical holder/timestamps and a brand-new server UID (uid-2), then
    /// times out the original CREATE reply.
    CommitDeleteAndRecreateThenTimeout,
    /// Server clears `metadata.uid` to empty on CREATE or UPDATE response.
    ReturnEmptyUidOnWrite,
    /// Server returns a different non-empty `metadata.uid` on UPDATE response.
    ReturnMismatchedUidOnWrite,
    /// Slow RPC that stalls for `delay_secs` before returning.
    SlowRpc(u64),
}

impl ServerState {
    fn check_no_overlap(&self) {
        for (i, a) in self.tenures.iter().enumerate() {
            for b in self.tenures.iter().skip(i + 1) {
                if a.holder != b.holder {
                    assert!(
                        a.end_tick <= b.start_tick || b.end_tick <= a.start_tick,
                        "SPLIT BRAIN DETECTED: {a:?} overlaps {b:?}"
                    );
                }
            }
        }
    }

    fn begin_or_extend(&mut self, holder: &str, token: i32, start_tick: u64, end_tick: u64) {
        if let Some(last) = self
            .tenures
            .iter_mut()
            .rev()
            .find(|t| t.holder == holder && t.token == token)
        {
            if end_tick > last.end_tick {
                last.end_tick = end_tick;
            }
        } else {
            self.tenures.push(Tenure {
                holder: holder.to_owned(),
                token,
                start_tick,
                end_tick,
            });
        }
        self.check_no_overlap();
    }

    fn submit_fenced_write(&mut self, token: &FencingToken) -> bool {
        let Some(current) = &self.lease else {
            return false;
        };
        let cur_uid = current.0.metadata.uid.as_str();
        let cur_holder = current.0.spec.holder_identity.as_deref().unwrap_or("");
        let cur_token = current.0.spec.lease_transitions.unwrap_or(0);
        let cur_acquire = current.0.spec.acquire_time.unwrap_or(MicroTime::ZERO);
        let ok = !cur_uid.is_empty()
            && cur_uid == token.lease_uid.as_ref()
            && cur_holder == token.holder_identity.as_ref()
            && cur_token == token.lease_transitions
            && cur_acquire == token.acquire_time;
        if !ok {
            if (token.lease_transitions, token.acquire_time) < (cur_token, cur_acquire)
                || cur_holder != token.holder_identity.as_ref()
                || cur_uid != token.lease_uid.as_ref()
                || cur_uid.is_empty()
            {
                self.stale_writes_rejected += 1;
            }
            return false;
        }
        if let Some(&(max_tok, max_acq, _)) = self.accepted_writes.last() {
            assert!(
                (token.lease_transitions, token.acquire_time) >= (max_tok, max_acq),
                "accepted fencing token went backwards: ({}, {:?}) < ({}, {:?})",
                token.lease_transitions,
                token.acquire_time,
                max_tok,
                max_acq
            );
        }
        for (tok, _, h) in &self.accepted_writes {
            if *tok == token.lease_transitions {
                assert_eq!(
                    h.as_str(),
                    token.holder_identity.as_ref(),
                    "two distinct holders accepted for token {tok}"
                );
            }
        }
        self.accepted_writes.push((
            token.lease_transitions,
            token.acquire_time,
            token.holder_identity.to_string(),
        ));
        true
    }
}

/// CAS-enforcing simulated API server implementing [`RkClient`] for a single candidate.
#[derive(Clone)]
struct SimLeaseClient {
    candidate_id: String,
    clock: Arc<ManualRuntimeClock>,
    state: Arc<Mutex<ServerState>>,
    global_secs: Arc<AtomicU64>,
}

impl SimLeaseClient {
    fn fault(&self) -> CandidateFault {
        self.state
            .lock()
            .unwrap()
            .faults
            .get(&self.candidate_id)
            .copied()
            .unwrap_or_default()
    }

    async fn maybe_delay(&self) {
        // Yield once so concurrent candidates genuinely interleave GET and CREATE/UPDATE CAS RPCs.
        tokio::task::yield_now().await;
        if let CandidateFault::SlowRpc(secs) = self.fault() {
            let target = self
                .clock
                .now_monotonic()
                .saturating_add(Duration::from_secs(secs));
            RuntimeClock::Manual(Arc::clone(&self.clock))
                .sleep_until(rk_controller_runtime::RuntimeInstant::Manual(target))
                .await;
        }
    }
}

impl RkClient for SimLeaseClient {
    type Watch = MockWatchStream;
    type TypedWatch<T: ResourceObject> = rk_client_api::MappedWatchStream<Self::Watch, T>;

    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Json
    }

    async fn get(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        self.maybe_delay().await;
        let fault = self.fault();
        if fault == CandidateFault::Partitioned {
            return Err(ClientError::from(Status::service_unavailable(
                "partitioned",
            )));
        }
        let mut guard = self.state.lock().unwrap();
        if fault == CandidateFault::FailNextGetOnce {
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::from(Status::service_unavailable(
                "recovery get failed",
            )));
        }
        let Some(lease) = &guard.lease else {
            return Err(ClientError::from(Status::not_found(
                GroupResource::new("coordination.k8s.io", "leases"),
                &target.name,
            )));
        };
        let body = lease.encode(ContentFormat::Json)?;
        Ok(RawObject::from_body(body)
            .with_resource_version(lease.0.metadata.resource_version.clone()))
    }

    async fn create(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        self.maybe_delay().await;
        let fault = self.fault();
        if fault == CandidateFault::Partitioned {
            return Err(ClientError::from(Status::service_unavailable(
                "partitioned",
            )));
        }
        let mut lease = LeaseResource::decode(&body)?;
        let mut guard = self.state.lock().unwrap();
        if guard.lease.is_some() {
            guard.cas_conflicts += 1;
            return Err(ClientError::from(Status::already_exists(
                GroupResource::new("coordination.k8s.io", "leases"),
                &lease.0.metadata.name,
            )));
        }
        guard.next_rv += 1;
        guard.next_uid += 1;
        let rv = guard.next_rv.to_string();
        lease.0.metadata.resource_version.clone_from(&rv);
        lease.0.metadata.uid = format!("lease-uid-{}", guard.next_uid);
        if let CandidateFault::ShortenLeaseDurationTo(short_secs) = fault {
            lease.0.spec.lease_duration_seconds = Some(short_secs);
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
        }
        if fault == CandidateFault::ReturnEmptyUidOnWrite {
            lease.0.metadata.uid.clear();
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
        }
        if fault == CandidateFault::CommitDeleteAndRecreateThenTimeout {
            // Simulate original Lease created with uid-1, then deleted & recreated
            // with identical holder/timestamps and a brand-new server UID (uid-2)
            // before the caller's recovery GET runs!
            guard.next_rv += 1;
            guard.next_uid += 1;
            lease.0.metadata.resource_version = guard.next_rv.to_string();
            lease.0.metadata.uid = format!("lease-uid-{}", guard.next_uid);
            guard.lease = Some(lease);
            guard.ambiguous_writes += 1;
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::timeout(
                "reply dropped after create while lease was deleted and recreated",
            ));
        }
        let encoded = lease.encode(ContentFormat::Json)?;
        guard.lease = Some(lease);
        if fault == CandidateFault::CommitThenTimeout {
            guard.ambiguous_writes += 1;
            // Clear one-shot fault so subsequent re-read succeeds and resolves ambiguity.
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::timeout("reply dropped after commit"));
        }
        if fault == CandidateFault::CommitThenTimeoutAndFailRecoveryGet {
            guard.ambiguous_writes += 1;
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::FailNextGetOnce);
            return Err(ClientError::timeout(
                "reply dropped after commit (recovery get will also fail)",
            ));
        }
        Ok(RawObject::from_body(encoded).with_resource_version(rv))
    }

    async fn update(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        self.state.lock().unwrap().update_calls += 1;
        self.maybe_delay().await;
        let fault = self.fault();
        if fault == CandidateFault::Partitioned {
            return Err(ClientError::from(Status::service_unavailable(
                "partitioned",
            )));
        }
        let mut incoming = LeaseResource::decode(&body)?;
        let mut guard = self.state.lock().unwrap();
        let Some(existing) = &guard.lease else {
            return Err(ClientError::from(Status::not_found(
                GroupResource::new("coordination.k8s.io", "leases"),
                &target.name,
            )));
        };
        if fault == CandidateFault::DropBeforeCommitThenTimeout {
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::timeout(
                "request dropped before reaching server",
            ));
        }
        if fault == CandidateFault::DropBeforeCommitWithAnnotationBumpThenTimeout {
            guard.next_rv += 1;
            let bumped_rv = guard.next_rv.to_string();
            if let Some(lease) = guard.lease.as_mut() {
                lease.0.metadata.resource_version = bumped_rv;
                lease
                    .0
                    .metadata
                    .annotations
                    .get_or_insert_with(BTreeMap::new)
                    .insert("unrelated".to_owned(), "rv-bump".to_owned());
            }
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::timeout(
                "request dropped before commit while unrelated annotation bumped RV",
            ));
        }
        // Strict optimistic concurrency control (CAS on resourceVersion).
        if incoming.0.metadata.resource_version != existing.0.metadata.resource_version {
            guard.cas_conflicts += 1;
            return Err(ClientError::from(Status::conflict(
                GroupResource::new("coordination.k8s.io", "leases"),
                &target.name,
                "stale resourceVersion",
            )));
        }
        let preserved_uid = existing.0.metadata.uid.clone();
        guard.next_rv += 1;
        let rv = guard.next_rv.to_string();
        incoming.0.metadata.resource_version.clone_from(&rv);
        incoming.0.metadata.uid = preserved_uid;
        if let CandidateFault::ShortenLeaseDurationTo(short_secs) = fault {
            incoming.0.spec.lease_duration_seconds = Some(short_secs);
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
        }
        if fault == CandidateFault::ReturnEmptyUidOnWrite {
            incoming.0.metadata.uid.clear();
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
        }
        if fault == CandidateFault::ReturnMismatchedUidOnWrite {
            "lease-uid-mismatched".clone_into(&mut incoming.0.metadata.uid);
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
        }
        let encoded = incoming.encode(ContentFormat::Json)?;
        guard.lease = Some(incoming);
        if fault == CandidateFault::CommitThenTimeout {
            guard.ambiguous_writes += 1;
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::Normal);
            return Err(ClientError::timeout("reply dropped after commit"));
        }
        if fault == CandidateFault::CommitThenTimeoutAndFailRecoveryGet {
            guard.ambiguous_writes += 1;
            guard
                .faults
                .insert(self.candidate_id.clone(), CandidateFault::FailNextGetOnce);
            return Err(ClientError::timeout(
                "reply dropped after commit (recovery get will also fail)",
            ));
        }
        let _ = self.global_secs.load(Ordering::SeqCst);
        Ok(RawObject::from_body(encoded).with_resource_version(rv))
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &ListOptions,
    ) -> Result<ListResult<RawObject>, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn patch(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn delete(
        &self,
        _ctx: &RequestContext,
        target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ClientError> {
        let mut guard = self.state.lock().unwrap();
        if guard.lease.take().is_some() {
            Ok(DeleteResult::Status(Box::new(Status::ok())))
        } else {
            Err(ClientError::from(Status::not_found(
                GroupResource::new("coordination.k8s.io", "leases"),
                &target.name,
            )))
        }
    }

    async fn delete_collection(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &DeleteCollectionOptions,
    ) -> Result<DeleteCollectionResult, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn watch(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &WatchOptions,
    ) -> Result<Self::Watch, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn get_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _opts: &GetOptions,
    ) -> Result<RawObject, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn update_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn patch_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn create_subresource(
        &self,
        _ctx: &RequestContext,
        _target: &ObjectRef,
        _subresource: &Subresource,
        _body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ClientError> {
        Err(ClientError::transport("unused"))
    }

    async fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: rk_client_api::NamespaceScope,
        opts: &WatchOptions,
    ) -> Result<Self::TypedWatch<T>, ClientError> {
        watch_typed_mapped(self, ctx, namespace, opts).await
    }
}

impl FencedWriteClient for SimLeaseClient {
    fn preferred_format(&self) -> ContentFormat {
        ContentFormat::Json
    }

    async fn create_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _collection: &CollectionRef,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected(format!(
                "stale fencing token {} from {}",
                token.lease_transitions, token.holder_identity
            )));
        }
        Ok(RawObject::from_body(body).with_resource_version(token.resource_version.to_string()))
    }

    async fn update_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected(format!(
                "stale fencing token {} from {}",
                token.lease_transitions, token.holder_identity
            )));
        }
        Ok(RawObject::from_body(body).with_resource_version(token.resource_version.to_string()))
    }

    async fn patch_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected("stale fencing token"));
        }
        Ok(RawObject::from_body(EncodedBody::new(
            ContentFormat::Json,
            patch.bytes,
        )))
    }

    async fn delete_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        _opts: &DeleteOptions,
    ) -> Result<DeleteResult<RawObject>, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected("stale fencing token"));
        }
        Ok(DeleteResult::Status(Box::new(Status::ok())))
    }

    async fn create_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        body: EncodedBody,
        _opts: &CreateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected("stale fencing token"));
        }
        Ok(RawObject::from_body(body))
    }

    async fn update_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        body: EncodedBody,
        _opts: &UpdateOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected("stale fencing token"));
        }
        Ok(RawObject::from_body(body))
    }

    async fn patch_subresource_fenced(
        &self,
        _ctx: &RequestContext,
        token: &FencingToken,
        _target: &ObjectRef,
        _subresource: &Subresource,
        patch: PatchBody,
        _opts: &PatchOptions,
    ) -> Result<RawObject, ControllerError> {
        self.maybe_delay().await;
        if !self.state.lock().unwrap().submit_fenced_write(token) {
            return Err(ControllerError::fencing_rejected("stale fencing token"));
        }
        Ok(RawObject::from_body(EncodedBody::new(
            ContentFormat::Json,
            patch.bytes,
        )))
    }
}

struct CandidateHarness {
    id: String,
    mono_offset_secs: u64,
    clock: Arc<ManualRuntimeClock>,
    client: SimLeaseClient,
    elector: LeaseElector<SimLeaseClient>,
}

impl CandidateHarness {
    fn to_global_secs(&self, inst: rk_controller_runtime::RuntimeInstant) -> u64 {
        match inst {
            rk_controller_runtime::RuntimeInstant::Manual(d) => {
                d.as_secs().saturating_sub(self.mono_offset_secs)
            }
            rk_controller_runtime::RuntimeInstant::System(_) => {
                panic!("expected manual runtime instant in deterministic test")
            }
        }
    }
}

#[tokio::test]
async fn multi_candidate_fenced_lease_election_zero_split_brain() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));

    // 3 candidates with distinct monotonic offsets and skewed initial wall clocks!
    let offsets = [1_000u64, 5_432u64, 99_999u64];
    let wall_starts = [1_767_225_600i64, 1_767_225_600 + 3600, 1_767_225_600 - 3600];
    let mut nodes: Vec<CandidateHarness> = Vec::new();
    for i in 0..3 {
        let id = format!("node-{i}");
        let clock =
            ManualRuntimeClock::with_offsets(Duration::from_secs(offsets[i]), wall_starts[i]);
        let client = SimLeaseClient {
            candidate_id: id.clone(),
            clock: Arc::clone(&clock),
            state: Arc::clone(&server),
            global_secs: Arc::clone(&global_secs),
        };
        let cfg = LeaderElectionConfig::kube_system("kube-controller-manager", id.clone())
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock)))
            .with_jitter_seed(100 + i as u64);
        let elector = LeaseElector::new(client.clone(), cfg).expect("valid elector");
        nodes.push(CandidateHarness {
            id,
            mono_offset_secs: offsets[i],
            clock,
            client,
            elector,
        });
    }

    // Track any delayed/paused stale tokens to simulate stop-the-world pauses.
    let mut delayed_writes: Vec<(u64, FencingToken)> = Vec::new();

    // Helper: advance global time + all candidate monotonic clocks together by `secs`.
    let advance_all = |secs: u64, global: &AtomicU64, nodes: &[CandidateHarness]| {
        global.fetch_add(secs, Ordering::SeqCst);
        for n in nodes {
            n.clock.advance(Duration::from_secs(secs));
        }
    };

    // Deterministic fault-injection timeline across 220 simulated seconds:
    for tick in 0..110u64 {
        let now_global = global_secs.load(Ordering::SeqCst);

        // Inject NTP wall-clock jumps on alternating ticks (both forward and backward).
        if tick % 7 == 2 {
            let victim = (tick as usize) % nodes.len();
            let jump = if tick % 2 == 0 { 120i64 } else { -120i64 };
            nodes[victim].clock.jump_wall_secs(jump);
            server.lock().unwrap().ntp_jumps += 1;
        }

        // Inject ambiguous write (CommitThenTimeout) on tick 4 for current leader.
        if tick == 4 {
            let leader = server
                .lock()
                .unwrap()
                .lease
                .as_ref()
                .and_then(|l| l.0.spec.holder_identity.clone());
            if let Some(h) = leader {
                server
                    .lock()
                    .unwrap()
                    .faults
                    .insert(h, CandidateFault::CommitThenTimeout);
            }
        }

        // Inject full network partition of the current leader at ticks 12..25 and 48..62
        // to force monotonic step-down and clean leadership handovers!
        if tick == 12 || tick == 48 {
            let leader = server
                .lock()
                .unwrap()
                .lease
                .as_ref()
                .and_then(|l| l.0.spec.holder_identity.clone());
            if let Some(h) = leader {
                server
                    .lock()
                    .unwrap()
                    .faults
                    .insert(h, CandidateFault::Partitioned);
            }
        }
        if tick == 26 || tick == 64 {
            server.lock().unwrap().faults.clear();
        }

        // Deliver any previously paused stop-the-world writes whose pause finished.
        let mut still_paused = Vec::new();
        for (deliver_at, tok) in delayed_writes.drain(..) {
            if now_global >= deliver_at {
                let _accepted = server.lock().unwrap().submit_fenced_write(&tok);
            } else {
                still_paused.push((deliver_at, tok));
            }
        }
        delayed_writes = still_paused;

        // Exercise simultaneous CAS race on tick 0 (concurrent create) and tick 22 (concurrent takeover).
        if tick == 0 || tick == 22 {
            let (s0, s1, s2) = tokio::join!(
                nodes[0].elector.try_acquire_or_renew(),
                nodes[1].elector.try_acquire_or_renew(),
                nodes[2].elector.try_acquire_or_renew(),
            );
            for (idx, step) in [s0, s1, s2].into_iter().enumerate() {
                if let ElectionStep::Acquired(term) | ElectionStep::Renewed(term) = step {
                    let end = nodes[idx].to_global_secs(term.deadline());
                    server.lock().unwrap().begin_or_extend(
                        term.holder_identity(),
                        term.lease_transitions(),
                        now_global,
                        end,
                    );
                }
            }
        } else {
            for n in &nodes {
                let had_valid_term = n.elector.current_term().is_some();

                // If candidate holds a valid term, issue a real fenced write through
                // `FencedWriteSink` and occasionally capture a token to replay after a pause.
                if let Some(term) = n.elector.current_term() {
                    let sink = FencedWriteSink::new(n.client.clone(), term.clone());
                    let req_ctx =
                        RequestContext::new(rk_client_api::Identity::kube_controller_manager());
                    let target = ObjectRef::namespaced(
                        rk_client_api::GroupVersionResource::core_v1("pods"),
                        "default",
                        "work-pod",
                    );
                    if let Ok(token) = term.check_write_gate() {
                        sink.update(
                            &req_ctx,
                            &target,
                            EncodedBody::new(ContentFormat::Json, "{}"),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("FencedWriteSink write inside active tenure must commit");
                        if tick == 10 || tick == 46 {
                            // Freeze this token for 35s (> lease duration) to verify stale-write rejection!
                            delayed_writes.push((now_global + 35, token));
                        }
                    }
                } else if !had_valid_term {
                    // Check if NTP jump made wall clock look expired while monotonic clock protects leader.
                    let wall_now = n.clock.now_wall_micro();
                    let mut st = server.lock().unwrap();
                    if let Some(l) = &st.lease {
                        if let Some(rt) = l.0.spec.renew_time {
                            if l.0.spec.holder_identity.as_deref() != Some(n.id.as_str())
                                && wall_now.unix_seconds() > rt.unix_seconds() + 15
                            {
                                st.wall_vs_mono_prevented += 1;
                            }
                        }
                    }
                }

                let was_leading_before = n.elector.current_term().is_some();
                let before_ambig = server.lock().unwrap().ambiguous_writes;
                let step = n.elector.try_acquire_or_renew().await;
                let after_ambig = server.lock().unwrap().ambiguous_writes;
                match step {
                    ElectionStep::Acquired(term) | ElectionStep::Renewed(term) => {
                        if after_ambig > before_ambig {
                            server.lock().unwrap().ambiguous_resolved += 1;
                        }
                        let end = n.to_global_secs(term.deadline());
                        server.lock().unwrap().begin_or_extend(
                            term.holder_identity(),
                            term.lease_transitions(),
                            now_global,
                            end,
                        );
                    }
                    ElectionStep::Observed { .. }
                    | ElectionStep::Conflict
                    | ElectionStep::TransientError(_) => {
                        if was_leading_before && n.elector.current_term().is_none() {
                            server.lock().unwrap().gate_step_downs += 1;
                        }
                    }
                }
            }
        }

        // Advance all clocks by RETRY_PERIOD (2s) and check monotonic gate revocations.
        let prev_valid: Vec<bool> = nodes
            .iter()
            .map(|n| n.elector.current_term().is_some())
            .collect();
        advance_all(2, &global_secs, &nodes);
        for (i, n) in nodes.iter().enumerate() {
            if prev_valid[i] && n.elector.current_term().is_none() {
                server.lock().unwrap().gate_step_downs += 1;
            }
        }
    }

    // Verify all safety + positive coverage assertions!
    let st = server.lock().unwrap();
    st.check_no_overlap();

    let distinct_holders: BTreeSet<&str> = st.tenures.iter().map(|t| t.holder.as_str()).collect();
    assert!(
        distinct_holders.len() >= 2,
        "expected leadership to change hands across >= 2 candidates, saw {distinct_holders:?}"
    );
    assert!(st.cas_conflicts >= 1, "expected >= 1 CAS 409 conflict");
    assert!(st.ambiguous_writes >= 1, "expected >= 1 ambiguous write");
    assert!(
        st.ambiguous_resolved >= 1,
        "expected >= 1 ambiguous write resolved by re-read"
    );
    assert!(
        st.gate_step_downs >= 1,
        "expected >= 1 monotonic gate step-down"
    );
    assert!(
        st.stale_writes_rejected >= 1,
        "expected >= 1 stale leader write rejected by fencing token"
    );
    assert!(st.ntp_jumps >= 1, "expected >= 1 NTP wall-clock jump");
    assert!(
        st.wall_vs_mono_prevented >= 1,
        "expected >= 1 NTP wall-clock split-brain prevented by monotonic clock"
    );
    assert!(
        !st.accepted_writes.is_empty(),
        "expected fenced writes accepted"
    );
}

#[tokio::test]
async fn slow_renewal_past_renew_deadline_revokes_term_before_lease_expiry() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();

    let client = SimLeaseClient {
        candidate_id: "slow-leader".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let cfg = LeaderElectionConfig::kube_system("watchdog-lease", "slow-leader")
        .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = Arc::new(LeaseElector::new(client, cfg).expect("elector"));

    let shutdown = rk_informer::ShutdownController::new();
    let term_cancelled_at = Arc::new(Mutex::new(None::<Duration>));

    let e_task = Arc::clone(&elector);
    let c_task = Arc::clone(&clock);
    let cancelled_at = Arc::clone(&term_cancelled_at);
    let sig = shutdown.signal();
    let runner = tokio::spawn(async move {
        e_task
            .run_once(sig, move |term| {
                let c = Arc::clone(&c_task);
                let out = Arc::clone(&cancelled_at);
                async move {
                    let mut term_sig = term.shutdown_signal();
                    term_sig.cancelled().await;
                    *out.lock().unwrap() = Some(c.now_monotonic());
                }
            })
            .await
            .unwrap();
    });

    // Let elector acquire initial lease at t=0 (deadline = t=10s, lease expires at t=15s).
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(elector.current_term().is_some());

    // Inject a 30-second blackhole stall on renewal RPCs!
    server
        .lock()
        .unwrap()
        .faults
        .insert("slow-leader".to_owned(), CandidateFault::SlowRpc(30));

    // Advance 2s -> triggers renewal RPC which stalls for 30s.
    clock.advance(Duration::from_secs(2));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(
        term_cancelled_at.lock().unwrap().is_none(),
        "still inside renew_deadline at t=2s"
    );

    // Advance +8s -> t=10s == renew_deadline (5s BEFORE lease_duration 15s!):
    // watchdog MUST abort the hung RPC and revoke the term immediately!
    clock.advance(Duration::from_secs(8));
    tokio::time::timeout(Duration::from_secs(2), runner)
        .await
        .expect("elector must exit promptly upon renew_deadline revocation")
        .expect("runner ok");

    let revoked_at = term_cancelled_at
        .lock()
        .unwrap()
        .expect("term shutdown_signal must have fired");
    assert_eq!(
        revoked_at, RENEW_DEADLINE,
        "term must revoke at renew_deadline (10s), strictly before lease_duration (15s)"
    );
}

#[test]
fn leader_election_config_rejects_fractional_lease_duration_and_invalid_deadline() {
    // 1.9s Lease with 1.5s deadline would truncate to 1s on the wire while keeping
    // a 1.5s local gate -> MUST be rejected!
    let cfg_frac = LeaderElectionConfig::kube_system("lease-a", "node-a").with_timings(
        Duration::from_millis(1_900),
        Duration::from_millis(1_500),
        Duration::from_millis(200),
    );
    let err = cfg_frac
        .validate()
        .expect_err("1.9s lease_duration with 1.5s renew_deadline must be rejected");
    assert_eq!(err.kind(), ControllerErrorKind::InvalidConfig);

    // Even 1.9s with 0.5s deadline must be rejected so wire leaseDurationSeconds never truncates.
    let cfg_frac2 = LeaderElectionConfig::kube_system("lease-a", "node-a").with_timings(
        Duration::from_millis(1_900),
        Duration::from_millis(500),
        Duration::from_millis(100),
    );
    assert_eq!(
        cfg_frac2
            .validate()
            .expect_err("fractional rejected")
            .kind(),
        ControllerErrorKind::InvalidConfig
    );

    // Whole-second 2s Lease with 1.5s renew_deadline and 200ms retry_period is valid.
    let cfg_ok = LeaderElectionConfig::kube_system("lease-a", "node-a").with_timings(
        Duration::from_secs(2),
        Duration::from_millis(1_500),
        Duration::from_millis(200),
    );
    assert!(cfg_ok.validate().is_ok());
}

#[tokio::test]
async fn ambiguous_renewal_with_unchanged_rv_never_extends_deadline() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let cfg = LeaderElectionConfig::kube_system("ambig-rv-lease", "node-a")
        .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = LeaseElector::new(client, cfg).expect("elector");

    // Acquire at t=0 -> deadline = t=10s, rv = "1".
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let orig_deadline = term.deadline();
    assert_eq!(term.resource_version().as_ref(), "1");

    // Advance monotonic clock by 4s AND jump wall clock backwards by 4s so the
    // renewal's `now_wall` collides with the ALREADY-STORED `renewTime`!
    // Drop the UPDATE before reaching the server (RV stays "1").
    clock.advance(Duration::from_secs(4));
    clock.jump_wall_secs(-4);
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::DropBeforeCommitThenTimeout,
    );

    let step = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step, ElectionStep::TransientError(_)),
        "unchanged RV must NOT be treated as committed renewal, got {step:?}"
    );
    assert_eq!(
        term.deadline(),
        orig_deadline,
        "inconclusive ambiguous renewal MUST retain old deadline and never extend leadership"
    );
    assert_eq!(term.resource_version().as_ref(), "1");

    // Now inject CommitThenTimeout (server commits -> RV advances "1" -> "2", then drops reply):
    // recovery MUST succeed because RV strictly changed!
    clock.advance(Duration::from_secs(2));
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::CommitThenTimeout);
    let step2 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step2, ElectionStep::Renewed(_)),
        "committed write with strictly new RV must recover, got {step2:?}"
    );
    assert!(term.deadline() > orig_deadline);
    assert_eq!(term.resource_version().as_ref(), "2");
}

#[tokio::test]
async fn fenced_write_sink_rejects_stalled_request_after_takeover_at_commit_boundary() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock_a = ManualRuntimeClock::paused();
    let clock_b = ManualRuntimeClock::paused();

    let client_a = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock_a),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let client_b = SimLeaseClient {
        candidate_id: "leader-b".to_owned(),
        clock: Arc::clone(&clock_b),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };

    let elector_a = LeaseElector::new(
        client_a.clone(),
        LeaderElectionConfig::kube_system("commit-fence-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_a))),
    )
    .expect("elector_a");
    let elector_b = LeaseElector::new(
        client_b.clone(),
        LeaderElectionConfig::kube_system("commit-fence-lease", "leader-b")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_b))),
    )
    .expect("elector_b");

    // 1. Leader A acquires term (transitions = 0), Leader B observes at t=0.
    let term_a = match elector_a.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired for A, got {other:?}"),
    };
    assert!(matches!(
        elector_b.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // 2. Leader A passes FencedWriteSink's pre-dispatch gate at t=0, then stalls
    //    in-flight for 25s (longer than lease_duration = 15s!).
    server
        .lock()
        .unwrap()
        .faults
        .insert("leader-a".to_owned(), CandidateFault::SlowRpc(25));
    let sink_a = FencedWriteSink::new(client_a.clone(), term_a.clone());
    let req_ctx = RequestContext::new(rk_client_api::Identity::kube_controller_manager());
    let pod_ref = ObjectRef::namespaced(
        rk_client_api::GroupVersionResource::core_v1("pods"),
        "default",
        "stalled-pod",
    );
    let stalled_write = {
        let sink = sink_a.clone();
        let ctx = req_ctx.clone();
        let target = pod_ref.clone();
        tokio::spawn(async move {
            sink.update(
                &ctx,
                &target,
                EncodedBody::new(ContentFormat::Json, "{\"stale\":true}"),
                &UpdateOptions::default(),
            )
            .await
        })
    };
    // Let leader A pass pre-dispatch check_write_gate() and park on SlowRpc(25).
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // 3. Advance both clocks 16s (> lease_duration): Leader B takes over (transitions = 1)
    //    and commits a write via FencedWriteSink.
    clock_a.advance(Duration::from_secs(16));
    clock_b.advance(Duration::from_secs(16));
    let term_b = match elector_b.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected takeover by B, got {other:?}"),
    };
    assert_eq!(term_b.lease_transitions(), 1);
    let sink_b = FencedWriteSink::new(client_b, term_b);
    sink_b
        .update(
            &req_ctx,
            &pod_ref,
            EncodedBody::new(ContentFormat::Json, "{\"fresh\":true}"),
            &UpdateOptions::default(),
        )
        .await
        .expect("Leader B fenced write must commit");

    // 4. Advance +10s (total 26s): Leader A's stalled request finally arrives at
    //    the commit boundary -> MUST be rejected with FencingRejected!
    clock_a.advance(Duration::from_secs(10));
    let stale_err = stalled_write
        .await
        .expect("join ok")
        .expect_err("stalled Leader A write must be rejected at commit boundary");
    assert_eq!(stale_err.kind(), ControllerErrorKind::FencingRejected);
    assert_eq!(server.lock().unwrap().stale_writes_rejected, 1);

    // Also verify LiveWriteSink pre-dispatch gate refuses writes once term_a expired.
    let live_a = LiveWriteSink::new(client_a).with_lease_term(term_a);
    let live_err = live_a
        .update(
            &req_ctx,
            &pod_ref,
            EncodedBody::new(ContentFormat::Json, "{}"),
            &UpdateOptions::default(),
        )
        .await
        .expect_err("LiveWriteSink pre-dispatch gate must reject expired term");
    assert_eq!(live_err.kind(), ControllerErrorKind::LeaseLost);
}

#[tokio::test]
async fn renewal_not_found_immediately_revokes_active_lease_term() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let cfg = LeaderElectionConfig::kube_system("deleted-lease", "node-a")
        .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = LeaseElector::new(client, cfg).expect("elector");

    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let sig = term.shutdown_signal();
    assert!(term.is_valid());

    // Delete the Lease on the server at t=2s (well before renew_deadline 10s!).
    clock.advance(Duration::from_secs(2));
    server.lock().unwrap().lease = None;

    // Next renewal gets 404 NotFound -> MUST immediately revoke local LeaseTerm!
    let step = elector.try_acquire_or_renew().await;
    assert!(matches!(step, ElectionStep::TransientError(_)));
    assert!(
        !term.is_valid(),
        "NotFound during renewal must immediately revoke term"
    );
    assert!(
        sig.is_triggered(),
        "NotFound during renewal must trigger term shutdown_signal immediately"
    );
    assert!(elector.current_term().is_none());
}

#[tokio::test]
async fn annotation_only_lease_updates_do_not_reset_monotonic_observation_timer() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock_a = ManualRuntimeClock::paused();
    let clock_b = ManualRuntimeClock::paused();

    let client_a = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock_a),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let client_b = SimLeaseClient {
        candidate_id: "leader-b".to_owned(),
        clock: Arc::clone(&clock_b),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };

    let elector_a = LeaseElector::new(
        client_a,
        LeaderElectionConfig::kube_system("annot-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_a))),
    )
    .expect("elector_a");
    let elector_b = LeaseElector::new(
        client_b,
        LeaderElectionConfig::kube_system("annot-lease", "leader-b")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_b))),
    )
    .expect("elector_b");

    // Leader A acquires at t=0, then stops renewing. Leader B observes at t=0.
    assert!(matches!(
        elector_a.try_acquire_or_renew().await,
        ElectionStep::Acquired(_)
    ));
    assert!(matches!(
        elector_b.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // Every 3s up to t=12s, mutate ONLY metadata.annotations + resourceVersion on the Lease.
    for step_idx in 1..=4u64 {
        clock_a.advance(Duration::from_secs(3));
        clock_b.advance(Duration::from_secs(3));
        {
            let mut st = server.lock().unwrap();
            st.next_rv += 1;
            let new_rv = st.next_rv.to_string();
            let lease = st.lease.as_mut().expect("lease exists");
            lease.0.metadata.resource_version = new_rv;
            lease
                .0
                .metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert("noise".to_owned(), format!("tick-{step_idx}"));
        }
        assert!(matches!(
            elector_b.try_acquire_or_renew().await,
            ElectionStep::Observed { .. }
        ));
    }

    // Advance +3s -> total 15s since Leader A's last spec update:
    // Leader B MUST take over using the newest RV despite annotation churn!
    clock_a.advance(Duration::from_secs(3));
    clock_b.advance(Duration::from_secs(3));
    let term_b = match elector_b.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected takeover at t=15s despite annotation churn, got {other:?}"),
    };
    assert_eq!(term_b.holder_identity(), "leader-b");
    assert_eq!(term_b.lease_transitions(), 1);
}

#[tokio::test]
async fn repeated_wall_clock_with_annotation_rv_bump_never_confirms_dropped_renewal() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let cfg = LeaderElectionConfig::kube_system("p1-2-lease", "node-a")
        .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
        .with_clock(RuntimeClock::Manual(Arc::clone(&clock)));
    let elector = LeaseElector::new(client, cfg).expect("elector");

    // Acquire at t=0 -> rv = "1", renewTime = T0, deadline = 10s.
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let orig_deadline = term.deadline();
    let orig_renew_time = server
        .lock()
        .unwrap()
        .lease
        .as_ref()
        .unwrap()
        .0
        .spec
        .renew_time
        .unwrap();

    // Advance monotonic clock by 4s AND jump wall clock backwards by 4s so the
    // wall clock repeats `orig_renew_time`. Drop the renewal before commit while
    // an unrelated annotation bumps RV ("1" -> "2").
    clock.advance(Duration::from_secs(4));
    clock.jump_wall_secs(-4);
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::DropBeforeCommitWithAnnotationBumpThenTimeout,
    );

    let step = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step, ElectionStep::TransientError(_)),
        "dropped renewal with unrelated annotation RV bump MUST NOT confirm renewal, got {step:?}"
    );
    assert_eq!(
        term.deadline(),
        orig_deadline,
        "dropped renewal MUST NOT extend write-gate deadline"
    );

    // Normal renewal while wall clock STILL repeats `orig_renew_time` MUST
    // strictly advance `renewTime` (by +1us) and succeed!
    let step2 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step2, ElectionStep::Renewed(_)),
        "normal renewal on repeated wall clock must succeed, got {step2:?}"
    );
    assert!(term.deadline() > orig_deadline);
    let new_renew_time = server
        .lock()
        .unwrap()
        .lease
        .as_ref()
        .unwrap()
        .0
        .spec
        .renew_time
        .unwrap();
    assert!(
        new_renew_time > orig_renew_time,
        "normal renewal on repeated wall clock must strictly advance renewTime: {new_renew_time:?} <= {orig_renew_time:?}"
    );
}

#[tokio::test]
async fn same_holder_reacquisition_advances_acquire_time_and_rejects_stalled_term1_write() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client.clone(),
        LeaderElectionConfig::kube_system("same-holder-reacq-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // 1. Leader A acquires term 1.
    let term1 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired term 1, got {other:?}"),
    };
    assert_eq!(term1.lease_transitions(), 0);
    let acq1 = term1.acquire_time();

    // 2. Leader A passes pre-dispatch gate in term 1 and stalls in-flight for 20s.
    server
        .lock()
        .unwrap()
        .faults
        .insert("leader-a".to_owned(), CandidateFault::SlowRpc(20));
    let sink1 = FencedWriteSink::new(client.clone(), term1.clone());
    let req_ctx = RequestContext::new(rk_client_api::Identity::kube_controller_manager());
    let pod_ref = ObjectRef::namespaced(
        rk_client_api::GroupVersionResource::core_v1("pods"),
        "default",
        "reacq-pod",
    );
    let stalled_term1_write = {
        let sink = sink1.clone();
        let ctx = req_ctx.clone();
        let target = pod_ref.clone();
        tokio::spawn(async move {
            sink.update(
                &ctx,
                &target,
                EncodedBody::new(ContentFormat::Json, "{\"term\":1}"),
                &UpdateOptions::default(),
            )
            .await
        })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // 3. Term 1 is revoked/lost, fault clears, wall clock repeats acq1, NO other
    //    holder takes over; Leader A reacquires term 2 as the SAME holder!
    term1.revoke();
    server
        .lock()
        .unwrap()
        .faults
        .insert("leader-a".to_owned(), CandidateFault::Normal);
    clock.advance(Duration::from_secs(5));
    clock.jump_wall_secs(-5); // repeat wall clock!

    let term2 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired term 2 on same-holder reacquisition, got {other:?}"),
    };
    assert_eq!(term2.holder_identity(), "leader-a");
    assert_eq!(term2.lease_transitions(), 0);
    assert!(
        term2.acquire_time() > acq1,
        "same-holder reacquisition must strictly advance acquire_time even on repeated wall clock: {:?} <= {:?}",
        term2.acquire_time(),
        acq1
    );

    // Term 2 write commits cleanly.
    let sink2 = FencedWriteSink::new(client, term2);
    sink2
        .update(
            &req_ctx,
            &pod_ref,
            EncodedBody::new(ContentFormat::Json, "{\"term\":2}"),
            &UpdateOptions::default(),
        )
        .await
        .expect("term 2 write must commit");

    // 4. Advance clock past the 20s stall: term 1's stalled write reaches the
    //    commit boundary -> MUST be rejected with FencingRejected!
    clock.advance(Duration::from_secs(16));
    let err = stalled_term1_write
        .await
        .expect("join ok")
        .expect_err("stalled term-1 write must be rejected after same-holder reacquisition");
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected);
    assert_eq!(server.lock().unwrap().stale_writes_rejected, 1);
}

#[tokio::test]
async fn renewal_completing_after_term_revoked_returns_lease_lost_not_revived_renewed() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = Arc::new(
        LeaseElector::new(
            client,
            LeaderElectionConfig::kube_system("try-extend-lease", "node-a")
                .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
                .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
        )
        .expect("elector"),
    );

    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let orig_deadline = term.deadline();

    // Start a slow renewal RPC (3s) while term is still valid.
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::SlowRpc(3));
    let renew_task = {
        let e = Arc::clone(&elector);
        tokio::spawn(async move { e.try_acquire_or_renew().await })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // Revoke term while renewal RPC is in flight!
    term.revoke();
    assert!(!term.is_valid());

    // Advance 3s so the server commits and returns Ok(updated).
    clock.advance(Duration::from_secs(3));
    let step = renew_task.await.expect("join ok");
    match step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("revoked term renewal must propagate LeaseLost, got {other:?}"),
    }
    assert!(
        !term.is_valid(),
        "revoked term must never be revived by late renewal"
    );
    assert_eq!(term.deadline(), orig_deadline);
}

#[tokio::test]
async fn preferred_holder_and_strategy_mutations_reset_observation_aging() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock_a = ManualRuntimeClock::paused();
    let clock_b = ManualRuntimeClock::paused();

    let client_a = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock_a),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let client_b = SimLeaseClient {
        candidate_id: "leader-b".to_owned(),
        clock: Arc::clone(&clock_b),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };

    let elector_a = LeaseElector::new(
        client_a,
        LeaderElectionConfig::kube_system("coord-fields-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_a))),
    )
    .expect("elector_a");
    let elector_b = LeaseElector::new(
        client_b,
        LeaderElectionConfig::kube_system("coord-fields-lease", "leader-b")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock_b))),
    )
    .expect("elector_b");

    // Leader A acquires at t=0; Leader B observes at t=0.
    assert!(matches!(
        elector_a.try_acquire_or_renew().await,
        ElectionStep::Acquired(_)
    ));
    assert!(matches!(
        elector_b.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // At t=10s, mutate ONLY `preferredHolder` -> must reset B's observed_at to t=10s!
    clock_b.advance(Duration::from_secs(10));
    {
        let mut st = server.lock().unwrap();
        st.next_rv += 1;
        let rv = st.next_rv.to_string();
        let lease = st.lease.as_mut().unwrap();
        lease.0.metadata.resource_version = rv;
        lease.0.spec.preferred_holder = Some("leader-b".to_owned());
    }
    assert!(matches!(
        elector_b.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // At t=20s (20s > 15s since t=0, but only 10s < 15s since preferredHolder changed):
    // Leader B MUST NOT take over yet!
    clock_b.advance(Duration::from_secs(10));
    assert!(
        matches!(
            elector_b.try_acquire_or_renew().await,
            ElectionStep::Observed { .. }
        ),
        "preferredHolder mutation at t=10s must have reset observed_at"
    );

    // At t=20s, mutate ONLY `strategy` -> must reset B's observed_at to t=20s!
    {
        let mut st = server.lock().unwrap();
        st.next_rv += 1;
        let rv = st.next_rv.to_string();
        let lease = st.lease.as_mut().unwrap();
        lease.0.metadata.resource_version = rv;
        lease.0.spec.strategy = Some("OldestEmulationVersion".to_owned());
    }
    assert!(matches!(
        elector_b.try_acquire_or_renew().await,
        ElectionStep::Observed { .. }
    ));

    // At t=30s (10s since strategy mutation): still Observed!
    clock_b.advance(Duration::from_secs(10));
    assert!(
        matches!(
            elector_b.try_acquire_or_renew().await,
            ElectionStep::Observed { .. }
        ),
        "strategy mutation at t=20s must have reset observed_at"
    );

    // At t=35s (15s since strategy mutation): Leader B takes over cleanly!
    clock_b.advance(Duration::from_secs(5));
    let term_b = match elector_b.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected takeover 15s after strategy mutation, got {other:?}"),
    };
    assert_eq!(term_b.holder_identity(), "leader-b");
    assert_eq!(term_b.lease_transitions(), 1);
}

#[tokio::test]
async fn consecutive_ambiguous_renewals_use_distinct_renew_time_and_reject_stale_attempt1_match() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("distinct-renew-lease", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // t=0s: acquire initial term (deadline = 10s, rv = "1").
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let orig_deadline = term.deadline();
    assert_eq!(term.resource_version().as_ref(), "1");

    // t=2s: Renewal attempt #1 commits on server (rv = "2", renew_time = T1),
    // but response is lost AND its recovery GET fails -> observed remains at rv = "1"!
    clock.advance(Duration::from_secs(2));
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::CommitThenTimeoutAndFailRecoveryGet,
    );
    let step1 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step1, ElectionStep::TransientError(_)),
        "attempt #1 with lost reply + failed recovery GET must return TransientError, got {step1:?}"
    );
    assert_eq!(term.deadline(), orig_deadline);
    let server_renew_t1 = server
        .lock()
        .unwrap()
        .lease
        .as_ref()
        .unwrap()
        .0
        .spec
        .renew_time
        .unwrap();
    assert_eq!(
        server
            .lock()
            .unwrap()
            .lease
            .as_ref()
            .unwrap()
            .0
            .metadata
            .resource_version,
        "2"
    );

    // t=7s: Jump wall clock backwards so `now_wall <= T1`! Attempt #2 is DROPPED
    // BEFORE COMMIT, and NOW its recovery GET succeeds and reads server's attempt #1
    // Lease (`rv = "2", renew_time = T1`).
    // Because `last_attempted_renew_time` forced attempt #2 to pick `T2 > T1`,
    // recovery GET MUST NOT match attempt #1 and MUST NOT extend deadline to t=17s!
    clock.advance(Duration::from_secs(5));
    clock.jump_wall_secs(-5);
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::DropBeforeCommitThenTimeout,
    );
    let step2 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step2, ElectionStep::TransientError(_)),
        "attempt #2 dropped before commit MUST NOT falsely match attempt #1's commit, got {step2:?}"
    );
    assert_eq!(
        term.deadline(),
        orig_deadline,
        "dropped attempt #2 MUST NOT extend leadership deadline from attempt #2's send time"
    );

    // Attempt #3 (normal) now CAS-updates cleanly from newly observed rv="2" with T3 > T2 > T1.
    let step3 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step3, ElectionStep::Renewed(_)),
        "attempt #3 must succeed cleanly, got {step3:?}"
    );
    assert!(term.deadline() > orig_deadline);
    let server_renew_t3 = server
        .lock()
        .unwrap()
        .lease
        .as_ref()
        .unwrap()
        .0
        .spec
        .renew_time
        .unwrap();
    assert!(server_renew_t3 > server_renew_t1);
}

#[tokio::test]
async fn server_shortened_lease_duration_is_rejected_on_create_and_renew() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("shortened-dur-lease", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // 1. Server shortens leaseDurationSeconds = 1 on CREATE (renew_deadline = 10s) -> REJECTED!
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::ShortenLeaseDurationTo(1),
    );
    let step = elector.try_acquire_or_renew().await;
    match step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("shortened leaseDurationSeconds on CREATE must be rejected, got {other:?}"),
    }
    assert!(
        elector.current_term().is_none(),
        "must not install active LeaseTerm for shortened leaseDurationSeconds"
    );

    // 2. Cleanly delete and acquire with valid 15s duration, then server shortens
    //    leaseDurationSeconds = 1 on renewal -> REJECTED and active term revoked!
    server.lock().unwrap().lease = None;
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected clean Acquired, got {other:?}"),
    };
    let orig_deadline = term.deadline();
    clock.advance(Duration::from_secs(2));
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::ShortenLeaseDurationTo(1),
    );
    let renew_step = elector.try_acquire_or_renew().await;
    match renew_step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("shortened leaseDurationSeconds on RENEW must be rejected, got {other:?}"),
    }
    assert!(
        !term.is_valid(),
        "active term must be revoked when server shortens leaseDurationSeconds below config"
    );
    assert_eq!(term.deadline(), orig_deadline);
}

#[tokio::test]
async fn delete_and_recreate_lease_at_same_wall_time_rejects_stalled_old_uid_write() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock1 = ManualRuntimeClock::paused();
    let client1 = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock1),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector1 = LeaseElector::new(
        client1.clone(),
        LeaderElectionConfig::kube_system("uid-recreate-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock1))),
    )
    .expect("elector1");

    // 1. Elector 1 creates Lease #1 at wall time T0 -> uid="lease-uid-1", transitions=0.
    let term1 = match elector1.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired term 1, got {other:?}"),
    };
    assert_eq!(term1.lease_transitions(), 0);
    assert_eq!(term1.lease_uid(), "lease-uid-1");
    let acq1 = term1.acquire_time();

    // 2. Elector 1 passes pre-dispatch gate in term 1 and stalls in-flight for 20s.
    server
        .lock()
        .unwrap()
        .faults
        .insert("leader-a".to_owned(), CandidateFault::SlowRpc(20));
    let sink1 = FencedWriteSink::new(client1.clone(), term1.clone());
    let req_ctx = RequestContext::new(rk_client_api::Identity::kube_controller_manager());
    let pod_ref = ObjectRef::namespaced(
        rk_client_api::GroupVersionResource::core_v1("pods"),
        "default",
        "uid-fenced-pod",
    );
    let stalled_term1_write = {
        let sink = sink1.clone();
        let ctx = req_ctx.clone();
        let target = pod_ref.clone();
        tokio::spawn(async move {
            sink.update(
                &ctx,
                &target,
                EncodedBody::new(ContentFormat::Json, "{\"lease\":1}"),
                &UpdateOptions::default(),
            )
            .await
        })
    };
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // 3. Delete Lease #1 on the server and recreate it from a restarted process
    //    (fresh LeaseElector with SAME holder_identity and SAME wall-clock time T0!).
    server.lock().unwrap().lease = None;
    server
        .lock()
        .unwrap()
        .faults
        .insert("leader-a".to_owned(), CandidateFault::Normal);
    let clock2 = ManualRuntimeClock::paused(); // identical starting wall time T0!
    let client2 = SimLeaseClient {
        candidate_id: "leader-a".to_owned(),
        clock: Arc::clone(&clock2),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector2 = LeaseElector::new(
        client2.clone(),
        LeaderElectionConfig::kube_system("uid-recreate-lease", "leader-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock2))),
    )
    .expect("elector2");

    let term2 = match elector2.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected Acquired term 2 on recreated Lease, got {other:?}"),
    };
    // Exact same holder, transitions == 0, AND identical wall-clock acquire_time —
    // ONLY server-assigned `lease_uid` distinguishes the recreated Lease!
    assert_eq!(term2.holder_identity(), term1.holder_identity());
    assert_eq!(term2.lease_transitions(), 0);
    assert_eq!(term2.acquire_time(), acq1);
    assert_eq!(term2.lease_uid(), "lease-uid-2");
    assert_ne!(term2.lease_uid(), term1.lease_uid());

    // Term 2 write commits cleanly.
    let sink2 = FencedWriteSink::new(client2, term2);
    sink2
        .update(
            &req_ctx,
            &pod_ref,
            EncodedBody::new(ContentFormat::Json, "{\"lease\":2}"),
            &UpdateOptions::default(),
        )
        .await
        .expect("term 2 write must commit");

    // 4. Advance clock1 past the 20s stall: term 1's stalled write from the deleted
    //    Lease (old UID) MUST be rejected with FencingRejected!
    clock1.advance(Duration::from_secs(21));
    let err = stalled_term1_write
        .await
        .expect("join ok")
        .expect_err("stalled write from deleted Lease (old UID) must be rejected");
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected);
    assert_eq!(server.lock().unwrap().stale_writes_rejected, 1);

    // Also verify empty lease_uid is rejected even if all other fields match.
    let mut forged = term1.fencing_token();
    forged.lease_uid = Arc::from("");
    assert!(
        !server.lock().unwrap().submit_fenced_write(&forged),
        "empty lease_uid fencing token must always be rejected"
    );
}

#[tokio::test]
async fn concurrent_try_acquire_or_renew_calls_are_serialized_without_clobbering_newer_term() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = Arc::new(
        LeaseElector::new(
            client,
            LeaderElectionConfig::kube_system("serialized-steps-lease", "node-a")
                .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
                .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
        )
        .expect("elector"),
    );

    // Phase 1: Call 1 stalls for 3s during CREATE while Call 2 starts concurrently.
    // `step_lock` must serialize them so Call 1 finishes Acquired(rv="1") first and
    // Call 2 cleanly renews to rv="2" without Call 1 ever clobbering Call 2!
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::SlowRpc(3));

    let e1 = Arc::clone(&elector);
    let call1 = tokio::spawn(async move { e1.try_acquire_or_renew().await });
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }

    // Clear fault for Call 2 while Call 1 is still parked inside its slow CREATE RPC.
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::Normal);
    let e2 = Arc::clone(&elector);
    let call2 = tokio::spawn(async move { e2.try_acquire_or_renew().await });
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    assert!(
        !call2.is_finished(),
        "concurrent call 2 must wait on step_lock while call 1 is in flight"
    );

    // Release Call 1's 3s stall -> Call 1 acquires rv="1", then Call 2 renews to rv="2".
    clock.advance(Duration::from_secs(3));
    let step1 = call1.await.expect("call1 join");
    let step2 = call2.await.expect("call2 join");

    let term1 = match step1 {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected call 1 Acquired, got {other:?}"),
    };
    let term2 = match step2 {
        ElectionStep::Renewed(t) => t,
        other => panic!("expected call 2 Renewed after call 1, got {other:?}"),
    };
    assert_eq!(term1.acquire_time(), term2.acquire_time());
    assert_eq!(term2.resource_version().as_ref(), "2");
    assert_eq!(
        elector
            .current_term()
            .expect("active term")
            .resource_version()
            .as_ref(),
        "2",
        "newer term state (rv=2) must never be overwritten by obsolete completion (rv=1)"
    );

    // Phase 2: Call A stalls past renew_deadline (11s) while Call B waits on step_lock.
    // Call A must fail with LeaseLost & revoke term1, then Call B acquires fresh term3
    // and installs it as active without Call A clobbering term3.
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::SlowRpc(11));
    let ea = Arc::clone(&elector);
    let call_a = tokio::spawn(async move { ea.try_acquire_or_renew().await });
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::Normal);
    let eb = Arc::clone(&elector);
    let call_b = tokio::spawn(async move { eb.try_acquire_or_renew().await });
    for _ in 0..6 {
        tokio::task::yield_now().await;
    }
    assert!(
        !call_b.is_finished(),
        "call B must wait on step_lock until stalled call A completes"
    );

    clock.advance(Duration::from_secs(11));
    let step_a = call_a.await.expect("call_a join");
    let step_b = call_b.await.expect("call_b join");
    assert!(
        matches!(step_a, ElectionStep::TransientError(_)),
        "call A exceeding renew_deadline must fail, got {step_a:?}"
    );
    let term3 = match step_b {
        ElectionStep::Acquired(t) => t,
        other => {
            panic!("call B must cleanly acquire fresh term after expired call A, got {other:?}")
        }
    };
    assert!(term3.is_valid());
    assert!(term3.acquire_time() > term1.acquire_time());
    let current = elector.current_term().expect("term3 installed");
    assert_eq!(current.acquire_time(), term3.acquire_time());
    assert_eq!(current.resource_version(), term3.resource_version());
}

#[tokio::test]
async fn ambiguous_create_delete_and_recreate_never_adopts_replacement_uid() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("ambig-create-lease", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // 1. Ambiguous CREATE where original Lease (lease-uid-1) is deleted and
    //    recreated with identical holder + timestamps and a brand-new server UID
    //    (lease-uid-2): recovery GET MUST NOT grant leadership or adopt lease-uid-2!
    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::CommitDeleteAndRecreateThenTimeout,
    );
    let step1 = elector.try_acquire_or_renew().await;
    assert!(
        matches!(step1, ElectionStep::TransientError(_)),
        "ambiguous CREATE must return unacquired TransientError rather than adopting replacement Lease, got {step1:?}"
    );
    assert!(
        elector.current_term().is_none(),
        "ambiguous CREATE must NOT install an active LeaseTerm from recovery GET"
    );
    assert_eq!(
        elector.observed_leader().as_deref(),
        Some("node-a"),
        "recovery GET should still record observed Lease state"
    );
    let (replacement_uid, replacement_rv, replacement_acq) = {
        let st = server.lock().unwrap();
        let l = st.lease.as_ref().expect("replacement lease on server");
        (
            l.0.metadata.uid.clone(),
            l.0.metadata.resource_version.clone(),
            l.0.spec.acquire_time.expect("acquire_time"),
        )
    };
    assert_eq!(replacement_uid, "lease-uid-2");
    assert_eq!(replacement_rv, "2");

    // 2. Subsequent retry MUST issue an explicit CAS PUT with known expected_uid
    //    ("lease-uid-2"), strictly advancing RV ("2" -> "3") and acquireTime/renewTime
    //    before granting leadership!
    let step2 = elector.try_acquire_or_renew().await;
    let term = match step2 {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected explicit CAS PUT acquisition on retry, got {other:?}"),
    };
    assert_eq!(term.lease_uid(), "lease-uid-2");
    assert_eq!(term.resource_version().as_ref(), "3");
    assert!(
        term.acquire_time() > replacement_acq,
        "explicit CAS PUT reacquisition must strictly advance acquire_time past replacement lease"
    );
    assert!(elector.current_term().is_some());
}

#[tokio::test]
async fn server_empty_metadata_uid_rejected_on_create_and_update() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("empty-uid-lease", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // 1. Server returns empty `metadata.uid` on CREATE -> MUST reject without installing a term!
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::ReturnEmptyUidOnWrite);
    let create_step = elector.try_acquire_or_renew().await;
    match create_step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("empty metadata.uid on CREATE must be rejected, got {other:?}"),
    }
    assert!(
        elector.current_term().is_none(),
        "empty metadata.uid on CREATE must not install an active LeaseTerm"
    );

    // 2. Existing server Lease with empty `metadata.uid` -> slow-path UPDATE also rejected!
    let existing_empty_step = elector.try_acquire_or_renew().await;
    match existing_empty_step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("existing Lease with empty metadata.uid must be rejected, got {other:?}"),
    }
    assert!(elector.current_term().is_none());

    // 3. Cleanly create a valid Lease with non-empty server UID, then inject empty
    //    `metadata.uid` on renewal UPDATE -> MUST reject and revoke active term!
    server.lock().unwrap().lease = None;
    let term = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected clean Acquired, got {other:?}"),
    };
    assert!(!term.lease_uid().is_empty());
    let orig_deadline = term.deadline();

    clock.advance(Duration::from_secs(2));
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::ReturnEmptyUidOnWrite);
    let renew_step = elector.try_acquire_or_renew().await;
    match renew_step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("empty metadata.uid on UPDATE must be rejected, got {other:?}"),
    }
    assert!(
        !term.is_valid(),
        "empty metadata.uid on renewal UPDATE must revoke active term"
    );
    assert_eq!(term.deadline(), orig_deadline);
    assert!(elector.current_term().is_none());
}

#[tokio::test]
async fn release_after_rejected_empty_uid_create_issues_zero_update_calls() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("release-empty-uid-create", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // Server returns empty `metadata.uid` on CREATE: CREATE is rejected, yet
    // `state.observed` recorded the Lease with `holderIdentity == "node-a"` and `uid == ""`.
    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::ReturnEmptyUidOnWrite);
    let create_step = elector.try_acquire_or_renew().await;
    match create_step {
        ElectionStep::TransientError(err) => {
            assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
        }
        other => panic!("empty metadata.uid on CREATE must be rejected, got {other:?}"),
    }
    assert!(elector.current_term().is_none());
    assert_eq!(elector.observed_leader().as_deref(), Some("node-a"));
    assert_eq!(server.lock().unwrap().update_calls, 0);

    // Calling `release()` MUST refuse to issue any UPDATE PUT when observed `metadata.uid` is empty.
    let released = elector.release().await.expect("release returns Ok(false)");
    assert!(
        !released,
        "release() must not report Ok(true) when observed metadata.uid is empty"
    );
    assert_eq!(
        server.lock().unwrap().update_calls,
        0,
        "release() after rejected empty-UID CREATE must issue zero UPDATE calls"
    );
}

#[tokio::test]
async fn release_rejects_empty_or_mismatched_uid_in_put_response() {
    let server = Arc::new(Mutex::new(ServerState::default()));
    let global_secs = Arc::new(AtomicU64::new(0));
    let clock = ManualRuntimeClock::paused();
    let client = SimLeaseClient {
        candidate_id: "node-a".to_owned(),
        clock: Arc::clone(&clock),
        state: Arc::clone(&server),
        global_secs: Arc::clone(&global_secs),
    };
    let elector = LeaseElector::new(
        client,
        LeaderElectionConfig::kube_system("release-uid-verify", "node-a")
            .with_timings(LEASE_DURATION, RENEW_DEADLINE, RETRY_PERIOD)
            .with_clock(RuntimeClock::Manual(Arc::clone(&clock))),
    )
    .expect("elector");

    // 1. Acquire a valid Lease, then inject empty `metadata.uid` in the release PUT response.
    let term1 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected clean Acquired, got {other:?}"),
    };
    assert!(!term1.lease_uid().is_empty());
    assert!(term1.is_valid());

    server
        .lock()
        .unwrap()
        .faults
        .insert("node-a".to_owned(), CandidateFault::ReturnEmptyUidOnWrite);
    let err = elector
        .release()
        .await
        .expect_err("release() must reject empty metadata.uid in PUT response");
    assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
    assert!(!term1.is_valid());
    assert!(elector.current_term().is_none());
    assert_eq!(server.lock().unwrap().update_calls, 1);

    // 2. Acquire a fresh valid Lease, then inject mismatched `metadata.uid` in the release PUT response.
    server.lock().unwrap().lease = None;
    let term2 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected clean Acquired for term 2, got {other:?}"),
    };
    assert!(!term2.lease_uid().is_empty());
    assert!(term2.is_valid());

    server.lock().unwrap().faults.insert(
        "node-a".to_owned(),
        CandidateFault::ReturnMismatchedUidOnWrite,
    );
    let err = elector
        .release()
        .await
        .expect_err("release() must reject mismatched metadata.uid in PUT response");
    assert_eq!(err.kind(), ControllerErrorKind::LeaseLost);
    assert!(!term2.is_valid());
    assert!(elector.current_term().is_none());
    assert_eq!(server.lock().unwrap().update_calls, 2);

    // 3. Matching non-empty `metadata.uid` in the release PUT response succeeds with Ok(true).
    server.lock().unwrap().lease = None;
    let term3 = match elector.try_acquire_or_renew().await {
        ElectionStep::Acquired(t) => t,
        other => panic!("expected clean Acquired for term 3, got {other:?}"),
    };
    assert!(term3.is_valid());
    let released = elector
        .release()
        .await
        .expect("matching non-empty UID release must succeed");
    assert!(released);
    assert!(!term3.is_valid());
    assert!(elector.current_term().is_none());
    assert_eq!(server.lock().unwrap().update_calls, 3);
}
