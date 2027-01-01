// Copyright 2026 RustKube Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package robustness

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
	"golang.org/x/sync/errgroup"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/tests/v3/framework/e2e"
	"go.etcd.io/etcd/tests/v3/robustness/client"
	"go.etcd.io/etcd/tests/v3/robustness/failpoint"
	"go.etcd.io/etcd/tests/v3/robustness/identity"
	"go.etcd.io/etcd/tests/v3/robustness/model"
	"go.etcd.io/etcd/tests/v3/robustness/report"
	"go.etcd.io/etcd/tests/v3/robustness/traffic"
	"go.etcd.io/etcd/tests/v3/robustness/validate"
)

var (
	rkRunsFlag       = flag.Int("rk-runs", 100, "Number of seeded 3-voter robustness runs to execute")
	rkSeedFlag       = flag.Int64("rk-seed", 1, "Base deterministic seed for robustness runs")
	rkParallelFlag   = flag.Int("rk-parallel", 4, "Maximum concurrent 3-voter clusters to run in parallel")
	rkReportOutFlag  = flag.String("rk-report-out", "", "Optional path to write structured JSON telemetry report")
	rkManifestFlag   = flag.String("rk-manifest", "", "Path to failpoints_manifest.json")
	rkAllowVolFlag   = flag.Bool("rk-allow-volatile", false, "Allow volatile (tmpfs) WAL data dirs")
	rkWaitBeforeFlag = flag.Duration("rk-wait-before", time.Second, "Traffic warm-up duration before fault injection")
	rkWaitAfterFlag  = flag.Duration("rk-wait-after", time.Second, "Traffic cool-down duration after fault injection")
	rkMinQPSFlag     = flag.Float64("rk-raise-minimal-qps", 0, "Raise (never lower) etcd's minimum traffic before the fault: a control that forces the low-traffic path")
	rkRunIndexFlag   = flag.Int("rk-run-index", -1, "Replay exactly one run index (seed = rk-seed + index; scenario and failpoint derive from the index)")
)

type rkScenarioSpec struct {
	Name    string
	Traffic traffic.Traffic
	Profile traffic.Profile
}

var rkTargetScenarios = []rkScenarioSpec{
	{
		Name:    "KubernetesHighTraffic/ClusterOfSize3",
		Traffic: traffic.Kubernetes,
		Profile: traffic.Profile{
			KeyValue:   &traffic.KeyValueHigh,
			Watch:      &traffic.WatchDefault,
			Compaction: &traffic.CompactionDefault,
		},
	},
	{
		Name:    "KubernetesLowTraffic/ClusterOfSize3",
		Traffic: traffic.Kubernetes,
		Profile: traffic.Profile{
			KeyValue:   &traffic.KeyValueMedium,
			Watch:      &traffic.WatchDefault,
			Compaction: &traffic.CompactionDefault,
		},
	},
	{
		Name:    "KubernetesCreateDelete/ClusterOfSize3",
		Traffic: traffic.KubernetesCreateDelete,
		Profile: traffic.Profile{
			KeyValue:   &traffic.KeyValueMedium,
			Watch:      &traffic.WatchDefault,
			Compaction: &traffic.CompactionDefault,
		},
	},
}

type rkManifest struct {
	SchemaVersion  int `json:"schema_version"`
	BlackBoxActive []struct {
		Name     string `json:"name"`
		Category string `json:"category"`
	} `json:"black_box_active"`
	NotApplicable []struct {
		Name     string `json:"name"`
		Status   string `json:"status"`
		Category string `json:"category"`
	} `json:"not_applicable"`
}

// rkTrafficTries bounds how often one run is tried when its traffic before the fault stays
// below etcd's minimum (KeyValue.MinimalQPS). etcd calls such a run unreliable, so it proves
// nothing either way. Only a try that passed every other check is repeated: a consistency
// failure ends the run at once. A run that is too slow in every try fails.
const rkTrafficTries = 3

// rkSlowTry is a try that passed every consistency check with too little traffic. The
// summary lists all of them (low_traffic_tries), and counts the runs that failed because
// every try was one (too_slow_runs).
type rkSlowTry struct {
	RunIndex   int     `json:"run_index"`
	Seed       int64   `json:"seed"`
	Scenario   string  `json:"scenario"`
	Failpoint  string  `json:"failpoint"`
	Try        int     `json:"try"`
	QPS        float64 `json:"qps_before_fault"`
	MinimalQPS float64 `json:"minimal_qps"`
}

type rkRunTelemetry struct {
	RunIndex             int     `json:"run_index"`
	Seed                 int64   `json:"seed"`
	Scenario             string  `json:"scenario"`
	Failpoint            string  `json:"failpoint"`
	FaultInjected        bool    `json:"fault_injected"`
	KVOperations         int     `json:"kv_operations"`
	WatchEvents          int     `json:"watch_events"`
	SerializableReads    int     `json:"serializable_reads"`
	PersistedWALRequests int     `json:"persisted_wal_requests"`
	MaxRevision          int64   `json:"max_revision"`
	LinearizationStatus  string  `json:"linearization_status"`
	WatchStatus          string  `json:"watch_status"`
	SerializableStatus   string  `json:"serializable_status"`
	DurationMs           int64   `json:"duration_ms"`
	QPSBeforeFault       float64 `json:"qps_before_fault"`
	MinimalQPS           float64 `json:"minimal_qps"`
	// FaultEvidence is the target-side proof that the injected fault actually
	// took effect (proxy frames, delayed WAL writes, Raft snapshot installs).
	FaultEvidence *rkFaultEvidence `json:"fault_evidence,omitempty"`
}

// rkFaultEvidence records what the fault observably did. A fault that leaves no
// evidence fails its run instead of silently counting as "injected".
type rkFaultEvidence struct {
	Member                   string `json:"member,omitempty"`
	ProxyFramesTx            int64  `json:"proxy_frames_tx,omitempty"`
	ProxyFramesRx            int64  `json:"proxy_frames_rx,omitempty"`
	ProxyFramesDropped       int64  `json:"proxy_frames_dropped,omitempty"`
	SnapshotsInstalledBefore uint64 `json:"snapshots_installed_before,omitempty"`
	SnapshotsInstalledAfter  uint64 `json:"snapshots_installed_after,omitempty"`
	DelayedWrites            uint64 `json:"delayed_writes,omitempty"`
	DelayedMs                uint64 `json:"delayed_ms,omitempty"`
	DelayControlErrors       uint64 `json:"delay_control_errors,omitempty"`
	Verified                 bool   `json:"verified"`
}

type rkSuiteSummary struct {
	SchemaVersion         int              `json:"schema_version"`
	TotalRuns             int              `json:"total_runs"`
	RequestedRunIndex     int              `json:"requested_run_index"`
	CompletedRuns         int              `json:"completed_runs"`
	PassedRuns            int              `json:"passed_runs"`
	FailedRuns            int              `json:"failed_runs"`
	SkippedRuns           int              `json:"skipped_runs"`
	BaseSeed              int64            `json:"base_seed"`
	TotalFaultsInjected   int              `json:"total_faults_injected"`
	FaultCountsByType     map[string]int   `json:"fault_counts_by_type"`
	ScenarioCounts        map[string]int   `json:"scenario_counts"`
	PorcupinePassed       int              `json:"porcupine_passed"`
	WatchPassed           int              `json:"watch_passed"`
	SerializablePassed    int              `json:"serializable_passed"`
	TotalKVOperations     int              `json:"total_kv_operations"`
	TotalWatchEvents      int              `json:"total_watch_events"`
	TotalSerializableOps  int              `json:"total_serializable_ops"`
	TotalPersistedWALReqs int              `json:"total_persisted_wal_requests"`
	MinSerializableReads  int              `json:"min_serializable_reads_per_run"`
	FaultsVerified        int              `json:"faults_verified"`
	SnapshotInstalls      int              `json:"snapshot_installs_verified"`
	SlowDiskDelays        int              `json:"slow_disk_delays_verified"`
	LowTrafficTries       []rkSlowTry      `json:"low_traffic_tries"`
	TooSlowRuns           int              `json:"too_slow_runs"`
	ManifestActiveCount   int              `json:"manifest_active_count"`
	ManifestNACount       int              `json:"manifest_na_count"`
	ElapsedMs             int64            `json:"elapsed_ms"`
	Runs                  []rkRunTelemetry `json:"runs"`
}

// ------------------------------------------------------------------ black-box failpoints

type rkNetworkPartitionLeader struct{}

func (f rkNetworkPartitionLeader) Name() string { return "NetworkPartitionLeader" }

func (f rkNetworkPartitionLeader) Available(config e2e.EtcdProcessClusterConfig, member e2e.EtcdProcess, _ traffic.Profile) bool {
	return config.ClusterSize >= 3 && member.PeerProxy() != nil
}

func (f rkNetworkPartitionLeader) Inject(ctx context.Context, _ *testing.T, lg *zap.Logger, clus *e2e.EtcdProcessCluster, _ time.Time, _ identity.Provider) ([]report.ClientReport, error) {
	leaderIdx, leaderID, origTerm, err := rkNetworkPartitionLeaderMemberIDs(ctx, clus)
	if err != nil {
		return nil, fmt.Errorf("find active leader before partition: %w", err)
	}
	leader := clus.Procs[leaderIdx]
	proxy := leader.PeerProxy()
	if proxy == nil {
		return nil, fmt.Errorf("member %s has nil PeerProxy", leader.Config().Name)
	}
	lg.Info("Partitioning active Raft leader via peer proxy",
		zap.String("leader", leader.Config().Name),
		zap.Uint64("leader_id", leaderID),
		zap.Uint64("orig_term", origTerm))

	proxy.BlackholeTx()
	proxy.BlackholeRx()
	restored := false
	restore := func() {
		if !restored {
			restored = true
			proxy.UnblackholeTx()
			proxy.UnblackholeRx()
		}
	}
	defer restore()

	// Wait until the remaining 2 voters elect a new leader in a strictly higher term.
	deadline := time.Now().Add(8 * time.Second)
	electedNew := false
	for time.Now().Before(deadline) {
		for i, proc := range clus.Procs {
			if i == leaderIdx {
				continue
			}
			st, err := rkMemberStatus(ctx, proc.EndpointsGRPC()[0])
			if err != nil {
				continue
			}
			if st.Leader != 0 && st.Leader != leaderID && st.RaftTerm > origTerm && st.Leader == st.Header.MemberId {
				lg.Info("Failover leader elected during partition",
					zap.String("new_leader", proc.Config().Name),
					zap.Uint64("new_term", st.RaftTerm))
				electedNew = true
				break
			}
		}
		if electedNew {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !electedNew {
		return nil, fmt.Errorf("remaining 2 voters failed to elect a new leader while %s was partitioned (orig_term=%d)", leader.Config().Name, origTerm)
	}

	// Let traffic run on the new quorum briefly, then heal the partition.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(350 * time.Millisecond):
	}
	restore()
	// Give the rejoined member a moment to catch up before verifyClusterHealth.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(250 * time.Millisecond):
	}
	return nil, nil
}

func rkMemberStatus(ctx context.Context, endpoint string) (*clientv3.StatusResponse, error) {
	c, err := clientv3.New(clientv3.Config{
		Endpoints:            []string{endpoint},
		Logger:               zap.NewNop(),
		DialTimeout:          500 * time.Millisecond,
		DialKeepAliveTime:    10 * time.Second,
		DialKeepAliveTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	rctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	return c.Status(rctx, endpoint)
}

// rkScrapeMetrics reads a member's Prometheus `/metrics` counters (served by
// rk-etcd-shim on its client URL).
func rkScrapeMetrics(ctx context.Context, clientURL string) (map[string]uint64, error) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, strings.TrimRight(clientURL, "/")+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s/metrics: HTTP %d", clientURL, resp.StatusCode)
	}
	out := make(map[string]uint64)
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, perr := strconv.ParseUint(fields[1], 10, 64)
		if perr != nil {
			return nil, fmt.Errorf("parse metric %q: %w", line, perr)
		}
		out[fields[0]] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if out["rk_raft_status_up"] != 1 {
		return nil, fmt.Errorf("%s/metrics: replica status unavailable", clientURL)
	}
	return out, nil
}

// rkMetric scrapes a single counter.
func rkMetric(ctx context.Context, clientURL, name string) (uint64, error) {
	m, err := rkScrapeMetrics(ctx, clientURL)
	if err != nil {
		return 0, err
	}
	v, ok := m[name]
	if !ok {
		return 0, fmt.Errorf("%s/metrics: missing %s", clientURL, name)
	}
	return v, nil
}

func rkSleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// rkWriteControl atomically replaces the slow-disk control file (tmp + rename), so
// the target never reads a torn or empty value.
func rkWriteControl(path string, delayMs int) error {
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	if err := os.WriteFile(tmp, []byte(fmt.Sprintf("%d\n", delayMs)), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type rkSlowDiskFsync struct {
	slowDiskDir string
	delayMs     int
	targetIdx   int
	ev          *rkFaultEvidence
}

func (f rkSlowDiskFsync) Name() string { return "SlowDiskFsync" }

func (f rkSlowDiskFsync) Available(config e2e.EtcdProcessClusterConfig, _ e2e.EtcdProcess, _ traffic.Profile) bool {
	return config.ClusterSize >= 3 && f.slowDiskDir != ""
}

func (f rkSlowDiskFsync) Inject(ctx context.Context, _ *testing.T, lg *zap.Logger, clus *e2e.EtcdProcessCluster, _ time.Time, _ identity.Provider) ([]report.ClientReport, error) {
	member := clus.Procs[f.targetIdx%len(clus.Procs)]
	url := member.Config().ClientURL
	f.ev.Member = member.Config().Name
	before, err := rkScrapeMetrics(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("slow disk: scrape %s before: %w", f.ev.Member, err)
	}
	ctrlPath := filepath.Join(f.slowDiskDir, member.Config().Name+".ms")
	if err := rkWriteControl(ctrlPath, f.delayMs); err != nil {
		return nil, fmt.Errorf("enable slow disk control %s: %w", ctrlPath, err)
	}
	defer func() {
		_ = rkWriteControl(ctrlPath, 0)
		_ = os.Remove(ctrlPath)
	}()
	lg.Info("Injected slow WAL fsync latency on single voter",
		zap.String("member", member.Config().Name),
		zap.Int("delay_ms", f.delayMs))
	if err := rkSleep(ctx, 1000*time.Millisecond); err != nil {
		return nil, err
	}
	if err := rkWriteControl(ctrlPath, 0); err != nil {
		return nil, fmt.Errorf("clear slow disk control %s: %w", ctrlPath, err)
	}
	// Let the slowed voter finish any in-flight fsync before post-fault health check.
	if err := rkSleep(ctx, time.Duration(f.delayMs+100)*time.Millisecond); err != nil {
		return nil, err
	}
	after, err := rkScrapeMetrics(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("slow disk: scrape %s after: %w", f.ev.Member, err)
	}
	f.ev.DelayedWrites = after["rk_wal_delayed_writes_total"] - before["rk_wal_delayed_writes_total"]
	f.ev.DelayedMs = after["rk_wal_delayed_ms_total"] - before["rk_wal_delayed_ms_total"]
	f.ev.DelayControlErrors = after["rk_wal_delay_control_errors_total"] - before["rk_wal_delay_control_errors_total"]
	if f.ev.DelayControlErrors != 0 {
		return nil, fmt.Errorf("slow disk on %s: %d control-file read errors", f.ev.Member, f.ev.DelayControlErrors)
	}
	if f.ev.DelayedWrites == 0 {
		return nil, fmt.Errorf("slow disk on %s: target recorded 0 delayed WAL writes", f.ev.Member)
	}
	f.ev.Verified = true
	return nil, nil
}

// rkDelayPeerNetwork mirrors upstream DelayPeerNetwork (75ms ± 50ms both ways for
// 1s) on a seed-chosen member and proves frames actually traversed the delayed proxy.
type rkDelayPeerNetwork struct {
	targetIdx int
	ev        *rkFaultEvidence
}

func (f rkDelayPeerNetwork) Name() string { return "DelayPeerNetwork" }

func (f rkDelayPeerNetwork) Available(config e2e.EtcdProcessClusterConfig, member e2e.EtcdProcess, _ traffic.Profile) bool {
	return config.ClusterSize > 1 && member.PeerProxy() != nil
}

func (f rkDelayPeerNetwork) Inject(ctx context.Context, _ *testing.T, lg *zap.Logger, clus *e2e.EtcdProcessCluster, _ time.Time, _ identity.Provider) ([]report.ClientReport, error) {
	member := clus.Procs[f.targetIdx%len(clus.Procs)]
	proxy := member.PeerProxy()
	f.ev.Member = member.Config().Name
	var tx, rx atomic.Int64
	proxy.ModifyTx(func(b []byte) []byte { tx.Add(1); return b })
	proxy.ModifyRx(func(b []byte) []byte { rx.Add(1); return b })
	proxy.DelayRx(75*time.Millisecond, 50*time.Millisecond)
	proxy.DelayTx(75*time.Millisecond, 50*time.Millisecond)
	lg.Info("Delaying traffic from and to member", zap.String("member", f.ev.Member))
	err := rkSleep(ctx, time.Second)
	proxy.UndelayRx()
	proxy.UndelayTx()
	proxy.UnmodifyRx()
	proxy.UnmodifyTx()
	if err != nil {
		return nil, err
	}
	f.ev.ProxyFramesTx, f.ev.ProxyFramesRx = tx.Load(), rx.Load()
	// rk-raft-store's peer transport is one-way per connection (each member dials its
	// peers), so after the TLS handshake a member's own proxy carries Raft frames in one
	// direction only; any frame through the delayed proxy proves the delay applied.
	if f.ev.ProxyFramesTx+f.ev.ProxyFramesRx == 0 {
		return nil, fmt.Errorf("delay on %s: frames through delayed proxy tx=%d rx=%d", f.ev.Member, f.ev.ProxyFramesTx, f.ev.ProxyFramesRx)
	}
	f.ev.Verified = true
	return nil, nil
}

// rkDropPeerNetwork mirrors upstream DropPeerNetwork (drop 50% both ways for 1s) with
// a seeded RNG and proves frames were actually dropped.
type rkDropPeerNetwork struct {
	targetIdx int
	seed      int64
	ev        *rkFaultEvidence
}

func (f rkDropPeerNetwork) Name() string { return "DropPeerNetwork" }

func (f rkDropPeerNetwork) Available(config e2e.EtcdProcessClusterConfig, member e2e.EtcdProcess, _ traffic.Profile) bool {
	return config.ClusterSize > 1 && member.PeerProxy() != nil
}

func (f rkDropPeerNetwork) Inject(ctx context.Context, _ *testing.T, lg *zap.Logger, clus *e2e.EtcdProcessCluster, _ time.Time, _ identity.Provider) ([]report.ClientReport, error) {
	member := clus.Procs[f.targetIdx%len(clus.Procs)]
	proxy := member.PeerProxy()
	f.ev.Member = member.Config().Name
	var mu sync.Mutex
	rng := mrand.New(mrand.NewSource(f.seed))
	var tx, rx, dropped atomic.Int64
	modify := func(n *atomic.Int64) func([]byte) []byte {
		return func(b []byte) []byte {
			n.Add(1)
			mu.Lock()
			drop := rng.Intn(100) < 50
			mu.Unlock()
			if drop {
				dropped.Add(1)
				return nil
			}
			return b
		}
	}
	proxy.ModifyRx(modify(&rx))
	proxy.ModifyTx(modify(&tx))
	lg.Info("Dropping traffic from and to member", zap.String("member", f.ev.Member))
	err := rkSleep(ctx, time.Second)
	proxy.UnmodifyRx()
	proxy.UnmodifyTx()
	if err != nil {
		return nil, err
	}
	f.ev.ProxyFramesTx, f.ev.ProxyFramesRx, f.ev.ProxyFramesDropped = tx.Load(), rx.Load(), dropped.Load()
	if f.ev.ProxyFramesDropped == 0 {
		return nil, fmt.Errorf("drop on %s: 0 frames dropped (tx=%d rx=%d)", f.ev.Member, f.ev.ProxyFramesTx, f.ev.ProxyFramesRx)
	}
	f.ev.Verified = true
	return nil, nil
}

// rkBlackholeUntilSnapshot runs upstream's exported Blackhole(.., waitTillSnapshot)
// on a seed-chosen member and then requires that member to report a real Raft
// snapshot install (not ordinary log catch-up) after the partition heals.
type rkBlackholeUntilSnapshot struct {
	targetIdx int
	ev        *rkFaultEvidence
}

func (f rkBlackholeUntilSnapshot) Name() string { return "BlackholeUntilSnapshot" }

func (f rkBlackholeUntilSnapshot) Available(config e2e.EtcdProcessClusterConfig, member e2e.EtcdProcess, _ traffic.Profile) bool {
	entries := config.ServerConfig.SnapshotCount + config.ServerConfig.SnapshotCatchUpEntries
	return config.ClusterSize > 1 && member.PeerProxy() != nil && entries <= 200 &&
		e2e.CouldSetSnapshotCatchupEntries(member.Config().ExecPath)
}

func (f rkBlackholeUntilSnapshot) Inject(ctx context.Context, t *testing.T, lg *zap.Logger, clus *e2e.EtcdProcessCluster, _ time.Time, _ identity.Provider) ([]report.ClientReport, error) {
	member := clus.Procs[f.targetIdx%len(clus.Procs)]
	url := member.Config().ClientURL
	f.ev.Member = member.Config().Name
	before, err := rkMetric(ctx, url, "rk_raft_snapshots_installed_total")
	if err != nil {
		return nil, fmt.Errorf("blackhole-until-snapshot: scrape %s before: %w", f.ev.Member, err)
	}
	f.ev.SnapshotsInstalledBefore = before
	// Upstream's waitTillSnapshot uses snapshot count + retained entries as
	// its revision gap. RustKube publishes checkpoints asynchronously, so
	// the leader can still have the missing log when that gap first opens.
	// Keep dropping traffic for one additional checkpoint interval. Only
	// change the wait threshold, never the running cluster or the install check.
	waitCluster, waitConfig := *clus, *clus.Cfg
	waitConfig.ServerConfig.SnapshotCatchUpEntries += waitConfig.ServerConfig.SnapshotCount
	waitCluster.Cfg = &waitConfig
	if err := failpoint.Blackhole(ctx, t, member, &waitCluster, true); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		after, err := rkMetric(ctx, url, "rk_raft_snapshots_installed_total")
		if err == nil {
			f.ev.SnapshotsInstalledAfter = after
			if after > before {
				lg.Info("Healed member installed a Raft snapshot",
					zap.String("member", f.ev.Member), zap.Uint64("before", before), zap.Uint64("after", after))
				f.ev.Verified = true
				return nil, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("blackhole-until-snapshot: %s never installed a Raft snapshot (installed %d -> %d, last scrape err: %v)",
				f.ev.Member, before, f.ev.SnapshotsInstalledAfter, err)
		}
		if err := rkSleep(ctx, 100*time.Millisecond); err != nil {
			return nil, err
		}
	}
}

// ------------------------------------------------------------------ mTLS generation

func rkGenerateClusterTLS(tlsDir string, clusterSize int) error {
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rk-raft-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(crand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("sign CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "ca.der"), caDER, 0o600); err != nil {
		return err
	}

	for nodeID := 1; nodeID <= clusterSize; nodeID++ {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
		if err != nil {
			return fmt.Errorf("generate node-%d key: %w", nodeID, err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(nodeID + 10)),
			Subject:      pkix.Name{CommonName: fmt.Sprintf("node-%d", nodeID)},
			DNSNames:     []string{fmt.Sprintf("node-%d.raft.rustkube.local", nodeID)},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		leafDER, err := x509.CreateCertificate(crand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			return fmt.Errorf("sign node-%d cert: %w", nodeID, err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			return fmt.Errorf("marshal node-%d key: %w", nodeID, err)
		}
		if err := os.WriteFile(filepath.Join(tlsDir, fmt.Sprintf("node-%d.cert.der", nodeID)), leafDER, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tlsDir, fmt.Sprintf("node-%d.key.der", nodeID)), keyDER, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------------ WAL dump -> model.EtcdRequest

type rkWalBatchOp struct {
	Op       string `json:"op"`
	KeyB64   string `json:"key_b64"`
	ValueB64 string `json:"value_b64,omitempty"`
}

type rkWalEntry struct {
	Type     string         `json:"type"`
	Rev      int64          `json:"rev"`
	KeyB64   string         `json:"key_b64,omitempty"`
	ValueB64 string         `json:"value_b64,omitempty"`
	Ops      []rkWalBatchOp `json:"ops,omitempty"`
}

func rkDumpPersistedRequests(binPath string, dataDirs []string, allowVolatile bool) ([]model.EtcdRequest, error) {
	args := []string{"--dump-ha-wal"}
	args = append(args, dataDirs...)
	if allowVolatile {
		args = append(args, "--unsafe-no-fsync")
	}
	cmd := exec.Command(binPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("rk-etcd-shim --dump-ha-wal failed: %w\noutput:\n%s", err, string(out))
	}
	var entries []rkWalEntry
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, fmt.Errorf("parse --dump-ha-wal JSON: %w\nraw: %s", err, string(out))
	}

	reqs := make([]model.EtcdRequest, 0, len(entries))
	for _, e := range entries {
		switch e.Type {
		case "put":
			k, err := base64.StdEncoding.DecodeString(e.KeyB64)
			if err != nil {
				return nil, fmt.Errorf("decode put key: %w", err)
			}
			v, err := base64.StdEncoding.DecodeString(e.ValueB64)
			if err != nil {
				return nil, fmt.Errorf("decode put value: %w", err)
			}
			reqs = append(reqs, model.EtcdRequest{
				Type: model.Txn,
				Txn: &model.TxnRequest{
					OperationsOnSuccess: []model.EtcdOperation{
						{
							Type: model.PutOperation,
							Put: model.PutOptions{
								Key:   string(k),
								Value: model.ToValueOrHash(string(v)),
							},
						},
					},
				},
			})
		case "delete":
			k, err := base64.StdEncoding.DecodeString(e.KeyB64)
			if err != nil {
				return nil, fmt.Errorf("decode delete key: %w", err)
			}
			reqs = append(reqs, model.EtcdRequest{
				Type: model.Txn,
				Txn: &model.TxnRequest{
					OperationsOnSuccess: []model.EtcdOperation{
						{
							Type:   model.DeleteOperation,
							Delete: model.DeleteOptions{Key: string(k)},
						},
					},
				},
			})
		case "batch":
			ops := make([]model.EtcdOperation, 0, len(e.Ops))
			for _, op := range e.Ops {
				k, err := base64.StdEncoding.DecodeString(op.KeyB64)
				if err != nil {
					return nil, fmt.Errorf("decode batch key: %w", err)
				}
				switch op.Op {
				case "put":
					v, err := base64.StdEncoding.DecodeString(op.ValueB64)
					if err != nil {
						return nil, fmt.Errorf("decode batch value: %w", err)
					}
					ops = append(ops, model.EtcdOperation{
						Type: model.PutOperation,
						Put: model.PutOptions{
							Key:   string(k),
							Value: model.ToValueOrHash(string(v)),
						},
					})
				case "delete":
					ops = append(ops, model.EtcdOperation{
						Type:   model.DeleteOperation,
						Delete: model.DeleteOptions{Key: string(k)},
					})
				default:
					return nil, fmt.Errorf("unknown batch op %q", op.Op)
				}
			}
			reqs = append(reqs, model.EtcdRequest{
				Type: model.Txn,
				Txn: &model.TxnRequest{
					OperationsOnSuccess: ops,
				},
			})
		case "compact":
			reqs = append(reqs, model.EtcdRequest{
				Type:    model.Compact,
				Compact: &model.CompactRequest{Revision: e.Rev},
			})
		default:
			return nil, fmt.Errorf("unknown WAL entry type %q", e.Type)
		}
	}
	return reqs, nil
}

// ------------------------------------------------------------------ single run

// rkPickBlackBoxFailpoint derives the fault, its target member and its parameters
// from the run index and the per-run seeded RNG, so `-rk-run-index` replays them.
func rkPickBlackBoxFailpoint(idx int, rng *mrand.Rand, slowDiskDir string) (string, failpoint.Failpoint, *rkFaultEvidence) {
	ev := &rkFaultEvidence{}
	target := rng.Intn(3)
	switch idx % 7 {
	case 0:
		return "Kill", failpoint.KillFailpoint, nil
	case 1:
		return "BlackholePeerNetwork", failpoint.BlackholePeerNetwork, nil
	case 2:
		return "BlackholeUntilSnapshot", rkBlackholeUntilSnapshot{targetIdx: target, ev: ev}, ev
	case 3:
		return "DelayPeerNetwork", rkDelayPeerNetwork{targetIdx: target, ev: ev}, ev
	case 4:
		return "DropPeerNetwork", rkDropPeerNetwork{targetIdx: target, seed: rng.Int63(), ev: ev}, ev
	case 5:
		return "NetworkPartitionLeader", rkNetworkPartitionLeader{}, nil
	default:
		return "SlowDiskFsync", rkSlowDiskFsync{
			slowDiskDir: slowDiskDir,
			delayMs:     250 + rng.Intn(150),
			targetIdx:   target,
			ev:          ev,
		}, ev
	}
}

func rkExecuteSingleRun(
	t *testing.T,
	runIdx int,
	runSeed int64,
	basePort int,
	scenario rkScenarioSpec,
	fpIdx int,
) rkRunTelemetry {
	startWall := time.Now()
	rng := mrand.New(mrand.NewSource(runSeed))
	lg := zaptest.NewLogger(t, zaptest.Level(zap.ErrorLevel))

	runDir, err := os.MkdirTemp("", fmt.Sprintf("rk-rob-run-%03d-*", runIdx))
	require.NoError(t, err)
	defer os.RemoveAll(runDir)

	tlsDir := filepath.Join(runDir, "tls")
	require.NoError(t, rkGenerateClusterTLS(tlsDir, 3))

	slowDiskDir := filepath.Join(runDir, "slow-disk")
	require.NoError(t, os.MkdirAll(slowDiskDir, 0o700))

	dataRoot := filepath.Join(runDir, "data")
	require.NoError(t, os.MkdirAll(dataRoot, 0o700))

	fpName, fp, evidence := rkPickBlackBoxFailpoint(fpIdx, rng, slowDiskDir)
	t.Logf("RK_RUN run=%03d seed=%d scenario=%s failpoint=%s replay=%q",
		runIdx, runSeed, scenario.Name, fpName,
		fmt.Sprintf("./tools/etcd-robustness-k8s/run.sh --seed %d --runs %d --run-index %d", *rkSeedFlag, *rkRunsFlag, runIdx))

	// Configure timing & snapshot cadence deterministically from runSeed.
	tickChoices := [][2]uint{
		{29, 271},
		{50, 450},
		{100, 800},
	}
	timing := tickChoices[rng.Intn(len(tickChoices))]
	snapCount := uint64(100)
	catchupEntries := uint64(50)
	if fpName == "BlackholeUntilSnapshot" {
		// Low snapshot count + catchup entries so real zstd snapshot transfer triggers rapidly.
		snapCount = 40
		catchupEntries = 20
	} else {
		snapChoices := []uint64{50, 100, 500}
		snapCount = snapChoices[rng.Intn(len(snapChoices))]
	}

	envVars := map[string]string{
		"RK_ETCD_SHIM_BACKEND":       "raft-ha",
		"RK_ETCD_SHIM_TLS_DIR":       tlsDir,
		"RK_ETCD_SHIM_SLOW_DISK_DIR": slowDiskDir,
	}
	if *rkAllowVolFlag {
		envVars["RK_ETCD_SHIM_ALLOW_VOLATILE"] = "1"
	}

	cfg := e2e.NewConfig(
		e2e.WithClusterSize(3),
		e2e.WithBasePort(basePort),
		e2e.WithPeerProxy(true),
		e2e.WithIsPeerTLS(true),
		e2e.WithKeepDataDir(true),
		e2e.WithDataDirPath(dataRoot),
		e2e.WithSnapshotCount(snapCount),
		e2e.WithSnapshotCatchUpEntries(catchupEntries),
		e2e.WithWatchProcessNotifyInterval(100*time.Millisecond),
		e2e.WithInitialClusterToken(fmt.Sprintf("rk-rob-seed-%d-%d", runSeed, runIdx)),
		e2e.WithEnvVars(envVars),
	)
	cfg.ServerConfig.TickMs = timing[0]
	cfg.ServerConfig.ElectionMs = timing[1]
	cfg.Logger = lg

	epc, err := e2e.InitEtcdProcessCluster(t, cfg)
	require.NoError(t, err, "run %d (%s/%s): InitEtcdProcessCluster", runIdx, scenario.Name, fpName)

	// Wire exact member-name -> clientURL map into every member's environment before starting.
	clientURLPairs := make([]string, 0, len(epc.Procs))
	memberDataDirs := make([]string, 0, len(epc.Procs))
	for _, proc := range epc.Procs {
		clientURLPairs = append(clientURLPairs, fmt.Sprintf("%s=%s", proc.Config().Name, proc.Config().ClientURL))
		memberDataDirs = append(memberDataDirs, proc.Config().DataDirPath)
	}
	clusterClientMap := strings.Join(clientURLPairs, ",")
	for _, proc := range epc.Procs {
		proc.Config().EnvVars["RK_ETCD_SHIM_CLUSTER_CLIENT_URLS"] = clusterClientMap
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	require.NoError(t, epc.Start(ctx), "run %d (%s/%s): cluster Start", runIdx, scenario.Name, fpName)
	stopped := false
	stopCluster := func() {
		if !stopped {
			stopped = true
			_ = forcestopCluster(epc)
		}
	}
	defer stopCluster()

	// Verify the selected black-box failpoint is available on every member (anti-vacuity).
	require.NoError(t, failpoint.Validate(epc, fp, scenario.Profile),
		"run %d: failpoint %s unavailable on cluster", runIdx, fpName)

	// Run traffic + watch collector + black-box failpoint injection concurrently.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	var g errgroup.Group
	var failpointClientReport []report.ClientReport
	var faultInjected bool
	// Written before failpointInjectedCh is sent to, read after SimulateTraffic received it.
	var faultStart time.Duration
	failpointInjectedCh := make(chan report.FailpointInjection, 1)

	baseTime := time.Now()
	ids := identity.NewIDProvider()

	g.Go(func() error {
		defer close(failpointInjectedCh)
		waitBefore := *rkWaitBeforeFlag + time.Duration(rng.Intn(150))*time.Millisecond
		time.Sleep(waitBefore)
		fr, err := failpoint.Inject(runCtx, t, lg, epc, fp, baseTime, ids)
		if err != nil {
			runCancel()
			return fmt.Errorf("failpoint %s injection failed: %w", fpName, err)
		}
		if fr == nil {
			runCancel()
			return fmt.Errorf("failpoint %s returned nil FailpointReport", fpName)
		}
		faultInjected = true
		waitAfter := *rkWaitAfterFlag + time.Duration(rng.Intn(150))*time.Millisecond
		time.Sleep(waitAfter)
		faultStart = fr.FailpointInjection.Start
		failpointInjectedCh <- fr.FailpointInjection
		failpointClientReport = fr.Client
		return nil
	})

	trafficSet := client.NewSet(ids, baseTime)
	defer trafficSet.Close()
	maxRevisionChan := make(chan int64, 1)
	var maxRevision int64
	var qpsBeforeFault float64
	// SimulateTraffic would fail the test on low traffic. The same check runs below on the
	// same reports, so the caller can repeat the run instead.
	profile := scenario.Profile
	minimalQPS := max(profile.KeyValue.MinimalQPS, *rkMinQPSFlag)
	keyValue := *profile.KeyValue
	keyValue.MinimalQPS = 0
	profile.KeyValue = &keyValue
	g.Go(func() error {
		defer close(maxRevisionChan)
		// Slightly earlier than SimulateTraffic's own start, which can only lower the result.
		trafficStart := time.Since(baseTime)
		opReport := traffic.SimulateTraffic(runCtx, t, lg, epc, profile, scenario.Traffic, failpointInjectedCh, trafficSet)
		before := traffic.CalculateStats(opReport, trafficStart, faultStart)
		qpsBeforeFault = before.QPS()
		maxRevision = report.OperationsMaxRevision(opReport)
		maxRevisionChan <- maxRevision
		return nil
	})

	watchSet := client.NewSet(ids, baseTime)
	defer watchSet.Close()
	g.Go(func() error {
		endpoints := processEndpoints(epc)
		return client.CollectClusterWatchEvents(runCtx, client.CollectClusterWatchEventsParam{
			Lg:              lg,
			Endpoints:       endpoints,
			MaxRevisionChan: maxRevisionChan,
			ClientSet:       watchSet,
		})
	})

	require.NoError(t, g.Wait(), "run %d (%s/%s): traffic/watch/failpoint group", runIdx, scenario.Name, fpName)
	require.True(t, faultInjected, "run %d (%s/%s): fault was NOT injected", runIdx, scenario.Name, fpName)
	if evidence != nil {
		require.True(t, evidence.Verified, "run %d (%s/%s): fault left no target-side evidence: %+v", runIdx, scenario.Name, fpName, *evidence)
	}

	// End-of-test HashKV parity check across all 3 live voters.
	require.NoError(t, client.CheckEndOfTestHashKV(ctx, epc),
		"run %d (%s/%s): CheckEndOfTestHashKV mismatch", runIdx, scenario.Name, fpName)

	clientReports := slices.Concat(trafficSet.Reports(), watchSet.Reports(), failpointClientReport)

	// Stop all 3 members cleanly before reading their durable rk-wal from disk.
	stopped = true
	if err := epc.ConcurrentStop(); err != nil {
		_ = forcestopCluster(epc)
	}

	persistedRequests, err := rkDumpPersistedRequests(e2e.BinPath.Etcd, memberDataDirs, *rkAllowVolFlag)
	require.NoError(t, err, "run %d (%s/%s): dump HA WAL", runIdx, scenario.Name, fpName)
	require.NotEmpty(t, persistedRequests, "run %d (%s/%s): persisted WAL requests empty (would silently skip watch/serializable validators)", runIdx, scenario.Name, fpName)

	validateCfg := validate.Config{ExpectRevisionUnique: scenario.Traffic.ExpectUniqueRevision()}
	result := validate.ValidateAndReturnVisualize(lg, validateCfg, clientReports, persistedRequests, 2*time.Minute)

	require.Equal(t, validate.Success, result.Assumptions.Status,
		"run %d (%s/%s): assumptions failed: %v", runIdx, scenario.Name, fpName, result.Assumptions.Error())
	require.Equal(t, validate.Success, result.Linearization.Status,
		"run %d (%s/%s): Porcupine linearization failed: %v", runIdx, scenario.Name, fpName, result.Linearization.Error())
	if result.Watch.Status != validate.Success {
		rkDumpBookmarkViolations(t, clientReports)
	}
	require.Equal(t, validate.Success, result.Watch.Status,
		"run %d (%s/%s): Watch validator failed or skipped (status=%s): %v", runIdx, scenario.Name, fpName, result.Watch.Status, result.Watch.Error())
	require.Equal(t, validate.Success, result.Serializable.Status,
		"run %d (%s/%s): Serializable validator failed or skipped (status=%s): %v", runIdx, scenario.Name, fpName, result.Serializable.Status, result.Serializable.Error())

	// Collect exact per-run operation counters.
	kvOps := 0
	watchEvents := 0
	serializableOps := 0
	for _, r := range clientReports {
		kvOps += len(r.KeyValue)
		for _, op := range r.KeyValue {
			req := op.Input.(model.EtcdRequest)
			resp := op.Output.(model.MaybeEtcdResponse)
			if req.Type == model.Range && req.Range.Revision != 0 && resp.Error == "" {
				serializableOps++
			}
		}
		for _, w := range r.Watch {
			for _, wr := range w.Responses {
				watchEvents += len(wr.Events)
			}
		}
	}
	require.Greater(t, kvOps, 0, "run %d: zero KV operations recorded", runIdx)
	require.Greater(t, watchEvents, 0, "run %d: zero watch events recorded", runIdx)
	require.Greater(t, serializableOps, 0, "run %d (%s/%s): zero serializable reads recorded (Serializable validator would be vacuous)", runIdx, scenario.Name, fpName)

	return rkRunTelemetry{
		RunIndex:             runIdx,
		Seed:                 runSeed,
		Scenario:             scenario.Name,
		Failpoint:            fpName,
		FaultInjected:        faultInjected,
		KVOperations:         kvOps,
		WatchEvents:          watchEvents,
		SerializableReads:    serializableOps,
		PersistedWALRequests: len(persistedRequests),
		MaxRevision:          maxRevision,
		LinearizationStatus:  string(result.Linearization.Status),
		WatchStatus:          string(result.Watch.Status),
		SerializableStatus:   string(result.Serializable.Status),
		DurationMs:           time.Since(startWall).Milliseconds(),
		QPSBeforeFault:       qpsBeforeFault,
		MinimalQPS:           minimalQPS,
		FaultEvidence:        evidence,
	}
}

// rkDumpBookmarkViolations re-runs upstream's bookmarkable rule and logs the response
// window around every violation (request, per-response time / progress flag / header
// revision / event revisions / error), so a failing seed is diagnosable from the log.
func rkDumpBookmarkViolations(t *testing.T, reports []report.ClientReport) {
	for _, r := range reports {
		for opIdx, op := range r.Watch {
			var lastProgress, lastEvent int64
			for i, resp := range op.Responses {
				bad := false
				for _, ev := range resp.Events {
					if ev.Revision <= lastProgress {
						bad = true
					}
					lastEvent = ev.Revision
				}
				if resp.IsProgressNotify {
					if resp.Revision < lastProgress || resp.Revision < lastEvent {
						bad = true
					}
					lastProgress = resp.Revision
				}
				if !bad {
					continue
				}
				t.Logf("RK_BOOKMARK_VIOLATION client=%d op=%d req=%+v at response %d/%d", r.ClientID, opIdx, op.Request, i, len(op.Responses))
				lo, hi := max(0, i-8), min(len(op.Responses), i+3)
				for j := lo; j < hi; j++ {
					w := op.Responses[j]
					revs := make([]int64, 0, len(w.Events))
					for _, ev := range w.Events {
						revs = append(revs, ev.Revision)
					}
					t.Logf("  #%d t=%v progress=%v header=%d events=%v err=%q", j, w.Time, w.IsProgressNotify, w.Revision, revs, w.Error)
				}
			}
		}
	}
}

// NameIDHint is not on upstream EtcdServerProcessConfig; resolve member IDs via Status.
func rkNetworkPartitionLeaderMemberIDs(ctx context.Context, clus *e2e.EtcdProcessCluster) (leaderIdx int, leaderID uint64, origTerm uint64, err error) {
	for i, proc := range clus.Procs {
		st, serr := rkMemberStatus(ctx, proc.EndpointsGRPC()[0])
		if serr != nil {
			continue
		}
		if st.Leader != 0 && st.Leader == st.Header.MemberId {
			return i, st.Leader, st.RaftTerm, nil
		}
	}
	return -1, 0, 0, fmt.Errorf("no leader elected among %d members", len(clus.Procs))
}

func TestRustKubeRobustnessK8s(t *testing.T) {
	totalRuns := *rkRunsFlag
	require.Greater(t, totalRuns, 0, "-rk-runs must be > 0")
	baseSeed := *rkSeedFlag
	parallel := *rkParallelFlag
	if parallel < 1 {
		parallel = 1
	}
	if parallel > totalRuns {
		parallel = totalRuns
	}

	// Verify structured failpoints manifest if supplied.
	manifestActiveCount := 0
	manifestNACount := 0
	if *rkManifestFlag != "" {
		raw, err := os.ReadFile(*rkManifestFlag)
		require.NoError(t, err, "read failpoints manifest %s", *rkManifestFlag)
		var m rkManifest
		require.NoError(t, json.Unmarshal(raw, &m), "parse failpoints manifest")
		require.Equal(t, 1, m.SchemaVersion, "manifest schema_version")
		require.NotEmpty(t, m.BlackBoxActive, "manifest must declare active black-box failpoints")
		require.NotEmpty(t, m.NotApplicable, "manifest must explicitly record N/A etcd-internal gofail points")
		for _, na := range m.NotApplicable {
			require.Equal(t, "N/A", na.Status, "not_applicable entry %s must have status N/A", na.Name)
		}
		manifestActiveCount = len(m.BlackBoxActive)
		manifestNACount = len(m.NotApplicable)
	}

	// Every run's config (seed, scenario, fault, fault target) derives from its index,
	// so `-rk-run-index` replays exactly one failed run of a larger suite.
	indices := make([]int, 0, totalRuns)
	if *rkRunIndexFlag >= 0 {
		indices = append(indices, *rkRunIndexFlag)
	} else {
		for i := 0; i < totalRuns; i++ {
			indices = append(indices, i)
		}
	}
	expectedRuns := len(indices)
	if parallel > expectedRuns {
		parallel = expectedRuns
	}

	suiteStart := time.Now()
	results := make([]rkRunTelemetry, expectedRuns)
	var mu sync.Mutex
	failedRuns := 0
	tooSlowRuns := 0
	lowTrafficTries := make([]rkSlowTry, 0)

	sem := make(chan struct{}, parallel)

	t.Run("runs", func(rt *testing.T) {
		for slot, i := range indices {
			slot := slot
			runIdx := i
			runSeed := baseSeed + int64(i)
			scenario := rkTargetScenarios[i%len(rkTargetScenarios)]
			fpIdx := i % 7
			basePort := 20000 + (runIdx%1800)*20
			subName := fmt.Sprintf("run_%03d_seed_%d/%s", runIdx, runSeed, scenario.Name)

			rt.Run(subName, func(st *testing.T) {
				st.Parallel()
				sem <- struct{}{}
				defer func() { <-sem }()

				completed := false
				defer func() {
					if !completed || st.Failed() {
						mu.Lock()
						failedRuns++
						mu.Unlock()
						st.Logf("RK_REPLAY run=%03d seed=%d scenario=%s cmd=%q", runIdx, runSeed, scenario.Name,
							fmt.Sprintf("./tools/etcd-robustness-k8s/run.sh --seed %d --runs %d --run-index %d", baseSeed, totalRuns, runIdx))
					}
				}()

				// A failed check ends the subtest inside rkExecuteSingleRun, so only a try
				// that passed them all can be repeated.
				var tel rkRunTelemetry
				for try := 1; ; try++ {
					tel = rkExecuteSingleRun(st, runIdx, runSeed, basePort, scenario, fpIdx)
					if tel.QPSBeforeFault >= tel.MinimalQPS {
						break
					}
					mu.Lock()
					lowTrafficTries = append(lowTrafficTries, rkSlowTry{
						RunIndex: runIdx, Seed: runSeed, Scenario: scenario.Name, Failpoint: tel.Failpoint,
						Try: try, QPS: tel.QPSBeforeFault, MinimalQPS: tel.MinimalQPS,
					})
					if try == rkTrafficTries {
						tooSlowRuns++
					}
					mu.Unlock()
					if st.Failed() || try == rkTrafficTries {
						st.Errorf("Requiring minimal %f qps before failpoint injection for test results to be reliable, got %f qps in try %d of %d",
							tel.MinimalQPS, tel.QPSBeforeFault, try, rkTrafficTries)
						break
					}
					st.Logf("RK_LOW_TRAFFIC run=%03d try=%d qps=%.1f minimum=%.1f: repeating", runIdx, try, tel.QPSBeforeFault, tel.MinimalQPS)
				}
				mu.Lock()
				results[slot] = tel
				mu.Unlock()
				completed = true
				if st.Failed() {
					return
				}
				st.Logf("PASS run=%03d seed=%d scenario=%s failpoint=%s kv=%d watch=%d ser=%d wal=%d rev=%d dur=%dms evidence=%+v",
					tel.RunIndex, tel.Seed, tel.Scenario, tel.Failpoint,
					tel.KVOperations, tel.WatchEvents, tel.SerializableReads,
					tel.PersistedWALRequests, tel.MaxRevision, tel.DurationMs, tel.FaultEvidence)
			})
		}
	})

	summary := rkSuiteSummary{
		SchemaVersion:       2,
		TotalRuns:           expectedRuns,
		RequestedRunIndex:   *rkRunIndexFlag,
		PassedRuns:          expectedRuns - failedRuns,
		FailedRuns:          failedRuns,
		SkippedRuns:         0,
		BaseSeed:            baseSeed,
		LowTrafficTries:     lowTrafficTries,
		TooSlowRuns:         tooSlowRuns,
		FaultCountsByType:   make(map[string]int),
		ScenarioCounts:      make(map[string]int),
		ManifestActiveCount: manifestActiveCount,
		ManifestNACount:     manifestNACount,
		ElapsedMs:           time.Since(suiteStart).Milliseconds(),
		Runs:                results,
	}

	summary.MinSerializableReads = -1
	for _, r := range results {
		if r.Scenario == "" {
			continue
		}
		summary.CompletedRuns++
		if summary.MinSerializableReads < 0 || r.SerializableReads < summary.MinSerializableReads {
			summary.MinSerializableReads = r.SerializableReads
		}
		if ev := r.FaultEvidence; ev != nil && ev.Verified {
			summary.FaultsVerified++
			if ev.SnapshotsInstalledAfter > ev.SnapshotsInstalledBefore {
				summary.SnapshotInstalls++
			}
			if ev.DelayedWrites > 0 {
				summary.SlowDiskDelays++
			}
		}
		summary.ScenarioCounts[r.Scenario]++
		if r.FaultInjected {
			summary.TotalFaultsInjected++
			summary.FaultCountsByType[r.Failpoint]++
		}
		if r.LinearizationStatus == string(validate.Success) {
			summary.PorcupinePassed++
		}
		if r.WatchStatus == string(validate.Success) {
			summary.WatchPassed++
		}
		if r.SerializableStatus == string(validate.Success) {
			summary.SerializablePassed++
		}
		summary.TotalKVOperations += r.KVOperations
		summary.TotalWatchEvents += r.WatchEvents
		summary.TotalSerializableOps += r.SerializableReads
		summary.TotalPersistedWALReqs += r.PersistedWALRequests
	}

	summaryBytes, err := json.MarshalIndent(summary, "", "  ")
	require.NoError(t, err)
	if *rkReportOutFlag != "" {
		require.NoError(t, os.WriteFile(*rkReportOutFlag, summaryBytes, 0o644))
	}

	// Print compact telemetry summary (without verbose per-run array) to test stdout.
	summaryCompact := summary
	summaryCompact.Runs = nil
	compactBytes, _ := json.MarshalIndent(summaryCompact, "", "  ")
	t.Logf("RK_ROBUSTNESS_SUMMARY=%s", string(compactBytes))

	// Strict anti-vacuity gates: fail loudly if any scenario/fault/validator was skipped.
	require.Equal(t, 0, failedRuns, "robustness runs failed")
	require.Equal(t, expectedRuns, summary.CompletedRuns, "completed run count mismatch")
	require.Equal(t, expectedRuns, summary.PassedRuns, "passed run count mismatch")
	require.Equal(t, expectedRuns, summary.TotalFaultsInjected, "every run must inject at least one verified black-box fault")
	require.Equal(t, expectedRuns, summary.PorcupinePassed, "Porcupine linearizability must pass on every run")
	require.Equal(t, expectedRuns, summary.WatchPassed, "Watch validator must pass (never skip) on every run")
	require.Equal(t, expectedRuns, summary.SerializablePassed, "Serializable validator must pass (never skip) on every run")
	require.Greater(t, summary.MinSerializableReads, 0, "every run must record serializable reads")
	require.Greater(t, summary.TotalKVOperations, 0, "total KV ops must be > 0")
	require.Greater(t, summary.TotalWatchEvents, 0, "total watch events must be > 0")
	require.Greater(t, summary.TotalSerializableOps, 0, "total serializable reads must be > 0")
	require.Greater(t, summary.TotalPersistedWALReqs, 0, "total persisted WAL requests must be > 0")

	for _, r := range results {
		switch r.Failpoint {
		case "BlackholeUntilSnapshot", "DelayPeerNetwork", "DropPeerNetwork", "SlowDiskFsync":
			require.True(t, r.FaultEvidence != nil && r.FaultEvidence.Verified,
				"run %d: %s has no verified target-side evidence", r.RunIndex, r.Failpoint)
		}
	}
	require.Equal(t, summary.FaultCountsByType["BlackholeUntilSnapshot"], summary.SnapshotInstalls,
		"every BlackholeUntilSnapshot run must observe a Raft snapshot install")
	require.Equal(t, summary.FaultCountsByType["SlowDiskFsync"], summary.SlowDiskDelays,
		"every SlowDiskFsync run must observe target-side delayed WAL writes")

	if expectedRuns >= len(rkTargetScenarios) {
		for _, sc := range rkTargetScenarios {
			require.Greater(t, summary.ScenarioCounts[sc.Name], 0,
				"target scenario %s was never executed", sc.Name)
		}
	}
	if expectedRuns >= 7 {
		for _, name := range []string{
			"Kill",
			"BlackholePeerNetwork",
			"BlackholeUntilSnapshot",
			"DelayPeerNetwork",
			"DropPeerNetwork",
			"NetworkPartitionLeader",
			"SlowDiskFsync",
		} {
			require.Greater(t, summary.FaultCountsByType[name], 0,
				"black-box failpoint %s had 0 verified injections", name)
		}
	}
}
