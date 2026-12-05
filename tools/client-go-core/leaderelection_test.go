package clientgocore

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/utils/ptr"
)

type leadershipEpoch struct {
	Holder   string
	Epoch    int64
	Acquired time.Time
	Released time.Time
}

// TestLeaseLeaderElection runs two competing `client-go` `leaderelection.RunOrDie`
// electors backed by `coordination.k8s.io/v1` Lease objects against `rk-apiserver`.
// It verifies:
//   - Strict mutual exclusion (atomic active-leader count NEVER exceeds 1)
//   - Monotonic fencing epochs & non-overlapping leadership intervals
//   - Clean takeover after killing leader 1 (both graceful release and abrupt cancel)
func TestLeaseLeaderElection(t *testing.T) {
	t.Run("AbruptKillTakeover", func(t *testing.T) {
		runLeaderElectionTest(t, false)
	})
	t.Run("GracefulReleaseTakeover", func(t *testing.T) {
		runLeaderElectionTest(t, true)
	})
}

func runLeaderElectionTest(t *testing.T, releaseOnCancel bool) {
	t.Helper()
	srv := StartHarness(t, HarnessOptions{})
	cs, _ := srv.ProtobufClientset(t)

	const (
		ns            = "kube-system"
		leaseName     = "rk-controller-leader"
		leaseDuration = 3 * time.Second
	)

	// Ensure namespace exists (kube-system is pre-seeded, verify via Get).
	if _, err := cs.CoreV1().Namespaces().Get(context.Background(), ns, metav1.GetOptions{}); err != nil {
		t.Fatalf("get namespace %s: %v", ns, err)
	}

	var (
		activeLeaders atomic.Int32
		maxConcurrent atomic.Int32
		overlapFound  atomic.Bool
		epochCounter  atomic.Int64
		leadingWG     sync.WaitGroup

		mu     sync.Mutex
		epochs []leadershipEpoch
	)

	recordStart := func(holder string) int64 {
		cur := activeLeaders.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur > 1 {
			overlapFound.Store(true)
		}
		ep := epochCounter.Add(1)
		mu.Lock()
		epochs = append(epochs, leadershipEpoch{
			Holder:   holder,
			Epoch:    ep,
			Acquired: time.Now(),
		})
		mu.Unlock()
		return ep
	}

	recordStop := func(holder string, ep int64) {
		now := time.Now()
		mu.Lock()
		for i := range epochs {
			if epochs[i].Epoch == ep && epochs[i].Holder == holder {
				epochs[i].Released = now
				break
			}
		}
		mu.Unlock()
		activeLeaders.Add(-1)
	}

	type electorHandle struct {
		id        string
		wire      *WireInspector
		cancel    context.CancelFunc
		startedCh chan int64
		stoppedCh chan struct{}
		runDoneCh chan struct{}
	}

	startElector := func(id string) *electorHandle {
		// Give each elector its own clientset (separate HTTP/2 client identity).
		electorCS, electorWire := srv.ProtobufClientset(t)
		if releaseOnCancel {
			electorWire.SetInspectProtobufBodies(true)
		}
		ectx, ecancel := context.WithCancel(context.Background())
		h := &electorHandle{
			id:        id,
			wire:      electorWire,
			cancel:    ecancel,
			startedCh: make(chan int64, 1),
			stoppedCh: make(chan struct{}),
			runDoneCh: make(chan struct{}),
		}

		lock := &resourcelock.LeaseLock{
			LeaseMeta: metav1.ObjectMeta{
				Name:      leaseName,
				Namespace: ns,
			},
			Client: electorCS.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{
				Identity: id,
			},
		}

		cfg := leaderelection.LeaderElectionConfig{
			Lock:            lock,
			ReleaseOnCancel: releaseOnCancel,
			LeaseDuration:   leaseDuration,
			RenewDeadline:   2 * time.Second,
			RetryPeriod:     250 * time.Millisecond,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(lctx context.Context) {
					leadingWG.Add(1)
					defer leadingWG.Done()
					ep := recordStart(id)
					defer recordStop(id, ep)
					select {
					case h.startedCh <- ep:
					default:
					}
					// Actively monitor mutual exclusion while leading.
					ticker := time.NewTicker(50 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-lctx.Done():
							return
						case <-ticker.C:
							if activeLeaders.Load() > 1 {
								overlapFound.Store(true)
							}
						}
					}
				},
				OnStoppedLeading: func() {
					close(h.stoppedCh)
				},
			},
		}

		go func() {
			defer close(h.runDoneCh)
			leaderelection.RunOrDie(ectx, cfg)
		}()
		return h
	}

	// Launch two competing electors simultaneously.
	e1 := startElector("elector-1")
	e2 := startElector("elector-2")
	defer func() {
		e1.cancel()
		e2.cancel()
		<-e1.runDoneCh
		<-e2.runDoneCh
	}()

	// Phase 1: exactly one elector wins the lease.
	var first, second *electorHandle
	var firstEpoch int64
	select {
	case firstEpoch = <-e1.startedCh:
		first, second = e1, e2
	case firstEpoch = <-e2.startedCh:
		first, second = e2, e1
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for initial leader election")
	}

	if firstEpoch != 1 {
		t.Fatalf("expected initial fencing epoch 1, got %d", firstEpoch)
	}

	// Let leader 1 renew across multiple retry periods and verify leader 2 stays out.
	time.Sleep(900 * time.Millisecond)
	select {
	case ep := <-second.startedCh:
		t.Fatalf("second elector %s entered OnStartedLeading (epoch %d) while %s still held lease!", second.id, ep, first.id)
	default:
	}

	lease1, err := cs.CoordinationV1().Leases(ns).Get(context.Background(), leaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get Lease during phase 1: %v", err)
	}
	if ptr.Deref(lease1.Spec.HolderIdentity, "") != first.id {
		t.Fatalf("Lease holder=%q want=%q", ptr.Deref(lease1.Spec.HolderIdentity, ""), first.id)
	}
	if lease1.Spec.LeaseTransitions == nil {
		t.Fatalf("expected non-nil LeaseTransitions for leader 1")
	}
	t1 := *lease1.Spec.LeaseTransitions
	if t1 < 0 {
		t.Fatalf("expected LeaseTransitions >= 0 for leader 1, got %d", t1)
	}
	rv1 := parseRV(lease1.ResourceVersion)
	if rv1 == 0 {
		t.Fatalf("expected non-zero Lease resourceVersion for leader 1, got %q", lease1.ResourceVersion)
	}

	// For graceful release, watch Lease transitions starting at rv1 and record
	// leader 1's wire log offset before cancelling so we can prove client-go
	// persisted a 200 release PUT clearing holderIdentity BEFORE elector 2 acquires.
	var (
		leaseWatch            watch.Interface
		watchCancel           context.CancelFunc
		firstRecsBeforeCancel int
	)
	if releaseOnCancel {
		var watchCtx context.Context
		watchCtx, watchCancel = context.WithTimeout(context.Background(), 15*time.Second)
		defer watchCancel()
		leaseWatch, err = cs.CoordinationV1().Leases(ns).Watch(watchCtx, metav1.ListOptions{
			ResourceVersion: lease1.ResourceVersion,
		})
		if err != nil {
			t.Fatalf("watch Lease for graceful release verification: %v", err)
		}
		defer leaseWatch.Stop()
		// Capture wire offset immediately before cancel (after watch setup) so we
		// inspect leader 1's post-cancel release PUT response body and correlate it
		// with the cleared Lease observed on `leaseWatch`. An in-flight renewal PUT
		// started before cancel may still append after this offset (possibly with a
		// canceled body read), so candidate scanning tolerates non-release/errored
		// PUTs and records them in failure diagnostics.
		firstRecsBeforeCancel = len(first.wire.Records())
	}

	// Phase 2: kill/cancel leader 1 and wait for its OnStoppedLeading.
	first.cancel()
	select {
	case <-first.stoppedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("leader 1 (%s) did not stop cleanly", first.id)
	}
	<-first.runDoneCh

	var postCancelRecs []WireRecord
	if releaseOnCancel {
		postCancelRecs = first.wire.Records()[firstRecsBeforeCancel:]
		releasePutRVs, releasePutDiag := collectReleasePutCandidates(postCancelRecs, ns, leaseName)
		if len(releasePutRVs) == 0 {
			t.Fatalf("expected leader 1 graceful release to issue a 200 PUT to %s returning a cleared Lease (holderIdentity=\"\", leaseDurationSeconds=1); skipped/non-matching PUTs: %v",
				leaseObjectPath(ns, leaseName), releasePutDiag)
		}
	}

	// Phase 3: verify leader 2 takes over cleanly with monotonic epoch 2.
	var secondEpoch int64
	select {
	case secondEpoch = <-second.startedCh:
	case <-time.After(10 * time.Second):
		t.Fatalf("leader 2 (%s) did not take over lease after leader 1 died", second.id)
	}
	if secondEpoch != 2 {
		t.Fatalf("expected monotonic fencing epoch 2, got %d", secondEpoch)
	}

	// Let leader 2 hold and renew for a couple retry periods.
	time.Sleep(700 * time.Millisecond)
	lease2, err := cs.CoordinationV1().Leases(ns).Get(context.Background(), leaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get Lease during phase 3: %v", err)
	}
	if ptr.Deref(lease2.Spec.HolderIdentity, "") != second.id {
		t.Fatalf("Lease holder after failover=%q want=%q", ptr.Deref(lease2.Spec.HolderIdentity, ""), second.id)
	}
	if first.id == second.id {
		t.Fatalf("expected holderIdentity to switch to a distinct elector, both=%q", first.id)
	}
	if lease2.Spec.LeaseTransitions == nil {
		t.Fatalf("expected non-nil LeaseTransitions after failover")
	}
	t2 := *lease2.Spec.LeaseTransitions
	if t2 != t1+1 {
		t.Fatalf("expected persisted LeaseTransitions to advance monotonically from %d to %d, got %d", t1, t1+1, t2)
	}
	rv2 := parseRV(lease2.ResourceVersion)
	if rv2 <= rv1 {
		t.Fatalf("expected Lease resourceVersion to advance across failover: rv1=%d rv2=%d", rv1, rv2)
	}

	if releaseOnCancel {
		var (
			releaseRV  uint64
			takeoverRV uint64
		)
		watchDeadline := time.After(5 * time.Second)
	watchLoop:
		for {
			select {
			case ev, ok := <-leaseWatch.ResultChan():
				if !ok {
					t.Fatalf("Lease watch closed before observing rv2=%d (releaseRV=%d takeoverRV=%d)", rv2, releaseRV, takeoverRV)
				}
				l, ok := ev.Object.(*coordinationv1.Lease)
				if !ok || l.Name != leaseName {
					continue
				}
				rv := parseRV(l.ResourceVersion)
				holder := ptr.Deref(l.Spec.HolderIdentity, "")
				dur := ptr.Deref(l.Spec.LeaseDurationSeconds, 0)
				if holder == "" && dur == 1 && releaseRV == 0 {
					releaseRV = rv
				}
				if holder == second.id && takeoverRV == 0 {
					takeoverRV = rv
				}
				if rv >= rv2 {
					break watchLoop
				}
			case <-watchDeadline:
				t.Fatalf("timed out observing Lease watch up to rv2=%d (releaseRV=%d takeoverRV=%d)", rv2, releaseRV, takeoverRV)
			}
		}
		if releaseRV == 0 {
			t.Fatalf("graceful release did not persist a Lease update clearing holderIdentity=\"\" with leaseDurationSeconds=1")
		}
		if err := correlateReleasePutRV(postCancelRecs, ns, leaseName, releaseRV); err != nil {
			t.Fatalf("correlate leader 1 release PUT with watch event: %v", err)
		}
		if takeoverRV == 0 || releaseRV >= takeoverRV {
			t.Fatalf("expected graceful release (rv=%d) strictly before elector 2 takeover (rv=%d)", releaseRV, takeoverRV)
		}
	}

	// Stop leader 2 cleanly and wait for BOTH OnStartedLeading goroutines to exit
	// before asserting mutual exclusion and interval non-overlap.
	second.cancel()
	select {
	case <-second.stoppedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("leader 2 (%s) did not stop cleanly", second.id)
	}
	<-second.runDoneCh
	leadingWG.Wait()

	if activeLeaders.Load() != 0 {
		t.Fatalf("expected activeLeaders == 0 after both OnStartedLeading goroutines exited, got %d", activeLeaders.Load())
	}
	if overlapFound.Load() || maxConcurrent.Load() != 1 {
		t.Fatalf("mutual exclusion violated: overlap=%v maxConcurrent=%d", overlapFound.Load(), maxConcurrent.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(epochs) != 2 {
		t.Fatalf("expected exactly 2 leadership epochs, got %d: %+v", len(epochs), epochs)
	}
	if epochs[0].Holder == epochs[1].Holder {
		t.Fatalf("expected failover to distinct holder, got %s -> %s", epochs[0].Holder, epochs[1].Holder)
	}
	if epochs[0].Released.IsZero() || epochs[1].Released.IsZero() {
		t.Fatalf("expected both leadership epochs to record Released timestamps: %+v", epochs)
	}
	if epochs[1].Acquired.Before(epochs[0].Released) {
		t.Fatalf("leadership intervals overlapped: epoch1 released=%v > epoch2 acquired=%v",
			epochs[0].Released, epochs[1].Acquired)
	}
	failoverGap := epochs[1].Acquired.Sub(epochs[0].Released)
	if releaseOnCancel {
		// Graceful release must hand over well below the 3s lease expiry duration.
		const maxGracefulGap = 2 * time.Second
		if failoverGap >= leaseDuration || failoverGap >= maxGracefulGap {
			t.Fatalf("graceful release failoverGap=%v was not well below leaseDuration=%v (limit=%v)",
				failoverGap, leaseDuration, maxGracefulGap)
		}
	}
	t.Logf("leader election (releaseOnCancel=%v) verified: %s (epoch 1, rv=%d, t=%d) -> %s (epoch 2, rv=%d, t=%d), failoverGap=%v, maxConcurrent=%d",
		releaseOnCancel,
		epochs[0].Holder, rv1, t1,
		epochs[1].Holder, rv2, t2,
		failoverGap.Round(time.Millisecond),
		maxConcurrent.Load(),
	)
}

func leaseObjectPath(ns, leaseName string) string {
	return "/apis/coordination.k8s.io/v1/namespaces/" + ns + "/leases/" + leaseName
}

// collectReleasePutCandidates scans wire records for fully decoded HTTP 200
// Lease PUTs clearing holderIdentity with leaseDurationSeconds=1, collecting
// any non-200, read/decode-errored, or non-matching Lease PUTs into `diag`
// rather than failing immediately on an in-flight renewal interrupted by cancel.
func collectReleasePutCandidates(recs []WireRecord, ns, leaseName string) (releaseRVs []uint64, diag []string) {
	wantLeasePath := leaseObjectPath(ns, leaseName)
	for _, r := range recs {
		if r.Method != http.MethodPut || !strings.HasSuffix(r.Path, wantLeasePath) {
			continue
		}
		if r.StatusCode != http.StatusOK {
			diag = append(diag, fmt.Sprintf("status=%d err=%q", r.StatusCode, r.RespProtoErr))
			continue
		}
		if !r.RespBodyInspected || !r.RespProtoMagicOK || r.RespProtoErr != "" {
			diag = append(diag, fmt.Sprintf("status=%d inspected=%v magicOK=%v err=%q",
				r.StatusCode, r.RespBodyInspected, r.RespProtoMagicOK, r.RespProtoErr))
			continue
		}
		putLease, ok := r.RespObject.(*coordinationv1.Lease)
		if !ok || putLease == nil {
			diag = append(diag, fmt.Sprintf("status=%d object=%T", r.StatusCode, r.RespObject))
			continue
		}
		if putLease.Namespace != ns || putLease.Name != leaseName {
			diag = append(diag, fmt.Sprintf("status=%d lease=%s/%s", r.StatusCode, putLease.Namespace, putLease.Name))
			continue
		}
		holder := ptr.Deref(putLease.Spec.HolderIdentity, "")
		dur := ptr.Deref(putLease.Spec.LeaseDurationSeconds, 0)
		if holder != "" || dur != 1 {
			diag = append(diag, fmt.Sprintf("status=%d holder=%q dur=%d rv=%q",
				r.StatusCode, holder, dur, putLease.ResourceVersion))
			continue
		}
		rv := parseRV(putLease.ResourceVersion)
		if rv == 0 {
			diag = append(diag, fmt.Sprintf("status=%d holder=%q dur=%d invalid_rv=%q",
				r.StatusCode, holder, dur, putLease.ResourceVersion))
			continue
		}
		releaseRVs = append(releaseRVs, rv)
	}
	return releaseRVs, diag
}

func correlateReleasePutRV(recs []WireRecord, ns, leaseName string, releaseRV uint64) error {
	wantLeasePath := leaseObjectPath(ns, leaseName)
	releaseRVs, diag := collectReleasePutCandidates(recs, ns, leaseName)
	if len(releaseRVs) == 0 {
		return fmt.Errorf("no HTTP 200 cleared-Lease PUT to %s (holderIdentity=\"\", leaseDurationSeconds=1); skipped/non-matching PUTs: %v",
			wantLeasePath, diag)
	}
	if releaseRV == 0 {
		return fmt.Errorf("watch-observed releaseRV is 0 (candidates=%v, skipped/non-matching PUTs: %v)",
			releaseRVs, diag)
	}
	for _, putRV := range releaseRVs {
		if putRV == releaseRV {
			return nil
		}
	}
	return fmt.Errorf("graceful release watch event rv=%d did not match any HTTP 200 cleared-Lease PUT response RV (%v); skipped/non-matching PUTs: %v",
		releaseRV, releaseRVs, diag)
}

func TestCorrelateReleaseCandidateIgnoresCanceledRenewal(t *testing.T) {
	const (
		ns        = "kube-system"
		leaseName = "rk-controller-leader"
	)
	leasePath := leaseObjectPath(ns, leaseName)

	canceledRenewal := WireRecord{
		Method:            http.MethodPut,
		Path:              leasePath,
		StatusCode:        http.StatusOK,
		RespBodyInspected: true,
		RespProtoMagicOK:  false,
		RespProtoErr:      fmt.Sprintf("read response body: %v", context.Canceled),
	}
	clearedLeasePut := func(rv string) WireRecord {
		return WireRecord{
			Method:            http.MethodPut,
			Path:              leasePath,
			StatusCode:        http.StatusOK,
			RespBodyInspected: true,
			RespProtoMagicOK:  true,
			RespObject: &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       ns,
					Name:            leaseName,
					ResourceVersion: rv,
				},
				Spec: coordinationv1.LeaseSpec{
					HolderIdentity:       ptr.To(""),
					LeaseDurationSeconds: ptr.To[int32](1),
				},
			},
		}
	}

	t.Run("CanceledRenewalFollowedByValidRelease", func(t *testing.T) {
		recs := []WireRecord{canceledRenewal, clearedLeasePut("42")}
		if err := correlateReleasePutRV(recs, ns, leaseName, 42); err != nil {
			t.Fatalf("expected valid release PUT to correlate despite preceding canceled renewal, got error: %v", err)
		}
	})

	t.Run("OnlyCanceledRenewalFailsWithDiagnostics", func(t *testing.T) {
		err := correlateReleasePutRV([]WireRecord{canceledRenewal}, ns, leaseName, 42)
		if err == nil {
			t.Fatalf("expected failure when only canceled renewal PUT is present")
		}
		if !strings.Contains(err.Error(), context.Canceled.Error()) {
			t.Fatalf("expected diagnostics to include %q, got: %v", context.Canceled.Error(), err)
		}
	})

	t.Run("WrongReleaseRVFailsWithDiagnostics", func(t *testing.T) {
		recs := []WireRecord{canceledRenewal, clearedLeasePut("41")}
		err := correlateReleasePutRV(recs, ns, leaseName, 42)
		if err == nil {
			t.Fatalf("expected failure when release candidate RV does not match watch releaseRV")
		}
		if !strings.Contains(err.Error(), "41") || !strings.Contains(err.Error(), context.Canceled.Error()) {
			t.Fatalf("expected diagnostics to include candidate RV and canceled renewal error, got: %v", err)
		}
	})
}
