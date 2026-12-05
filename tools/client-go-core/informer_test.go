package clientgocore

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
)

type rvTracker struct {
	mu        sync.Mutex
	live      map[string]uint64
	added     int64
	updated   int64
	deleted   int64
	anomalies []string
}

func newRVTracker() *rvTracker {
	return &rvTracker{live: make(map[string]uint64)}
}

func parseRV(s string) uint64 {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func (tr *rvTracker) onAdd(name, rvStr string) {
	rv := parseRV(rvStr)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if prev, exists := tr.live[name]; exists {
		tr.anomalies = append(tr.anomalies, fmt.Sprintf("duplicate ADD for live %s (prevRV=%d newRV=%d)", name, prev, rv))
	}
	tr.live[name] = rv
	tr.added++
}

func (tr *rvTracker) onUpdate(name, oldRVStr, newRVStr string) {
	oldRV := parseRV(oldRVStr)
	newRV := parseRV(newRVStr)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	prev, exists := tr.live[name]
	if !exists {
		tr.anomalies = append(tr.anomalies, fmt.Sprintf("UPDATE for unknown %s (oldRV=%d newRV=%d)", name, oldRV, newRV))
	} else if newRV <= prev {
		tr.anomalies = append(tr.anomalies, fmt.Sprintf("non-monotonic or duplicate UPDATE for %s (prevRV=%d newRV=%d)", name, prev, newRV))
	}
	tr.live[name] = newRV
	tr.updated++
}

func (tr *rvTracker) onDelete(name, rvStr string) {
	rv := parseRV(rvStr)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	prev, exists := tr.live[name]
	if !exists {
		tr.anomalies = append(tr.anomalies, fmt.Sprintf("DELETE for absent %s (rv=%d)", name, rv))
	} else if rv > 0 && rv < prev {
		tr.anomalies = append(tr.anomalies, fmt.Sprintf("backwards RV on DELETE for %s (prevRV=%d delRV=%d)", name, prev, rv))
	}
	delete(tr.live, name)
	tr.deleted++
}

func (tr *rvTracker) summary() (added, updated, deleted int64, anomalies []string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	cp := make([]string, len(tr.anomalies))
	copy(cp, tr.anomalies)
	return tr.added, tr.updated, tr.deleted, cp
}

// TestInformerTenThousandRandomMutations runs real SharedInformers for both
// ConfigMaps and Pods against a live `rk-apiserver` while applying 10,000
// randomized Create/Update/Patch/Delete mutations in parallel bursts, then
// asserts exact key-for-key, resourceVersion-for-resourceVersion, label, and
// data convergence with zero missed or duplicated watch events.
func TestInformerTenThousandRandomMutations(t *testing.T) {
	srv := StartHarness(t, HarnessOptions{
		WatchQueueCapacity: 32768,
		RingMaxEvents:      65536,
		RingMaxBytes:       32 << 20,
	})
	cs, wire := srv.ProtobufClientset(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	const (
		ns             = "mutate-10k"
		totalMutations = 10000
		cmMutations    = 7000
		podMutations   = 3000
		cmWorkers      = 14
		podWorkers     = 6
		cmPoolPerW     = 12
		podPoolPerW    = 8
	)

	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create namespace %s: %v", ns, err)
	}

	factory := informers.NewSharedInformerFactoryWithOptions(cs, 0, informers.WithNamespace(ns))
	cmInf := factory.Core().V1().ConfigMaps().Informer()
	podInf := factory.Core().V1().Pods().Informer()

	cmTracker := newRVTracker()
	podTracker := newRVTracker()

	if _, err := cmInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			cm := obj.(*corev1.ConfigMap)
			cmTracker.onAdd(cm.Name, cm.ResourceVersion)
		},
		UpdateFunc: func(oldObj, newObj any) {
			o := oldObj.(*corev1.ConfigMap)
			n := newObj.(*corev1.ConfigMap)
			cmTracker.onUpdate(n.Name, o.ResourceVersion, n.ResourceVersion)
		},
		DeleteFunc: func(obj any) {
			cm, ok := obj.(*corev1.ConfigMap)
			if !ok {
				tomb, ok := obj.(cache.DeletedFinalStateUnknown)
				if !ok {
					return
				}
				cm = tomb.Obj.(*corev1.ConfigMap)
			}
			cmTracker.onDelete(cm.Name, cm.ResourceVersion)
		},
	}); err != nil {
		t.Fatalf("cm AddEventHandler: %v", err)
	}

	if _, err := podInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			p := obj.(*corev1.Pod)
			podTracker.onAdd(p.Name, p.ResourceVersion)
		},
		UpdateFunc: func(oldObj, newObj any) {
			o := oldObj.(*corev1.Pod)
			n := newObj.(*corev1.Pod)
			podTracker.onUpdate(n.Name, o.ResourceVersion, n.ResourceVersion)
		},
		DeleteFunc: func(obj any) {
			p, ok := obj.(*corev1.Pod)
			if !ok {
				tomb, ok := obj.(cache.DeletedFinalStateUnknown)
				if !ok {
					return
				}
				p = tomb.Obj.(*corev1.Pod)
			}
			podTracker.onDelete(p.Name, p.ResourceVersion)
		},
	}); err != nil {
		t.Fatalf("pod AddEventHandler: %v", err)
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), cmInf.HasSynced, podInf.HasSynced) {
		t.Fatalf("informers failed initial sync")
	}

	var (
		completed  atomic.Int64
		cmCreates  atomic.Int64
		cmUpdates  atomic.Int64
		cmPatches  atomic.Int64
		cmDeletes  atomic.Int64
		podCreates atomic.Int64
		podUpdates atomic.Int64
		podPatches atomic.Int64
		podDeletes atomic.Int64
		errMu      sync.Mutex
		firstErr   error
		wg         sync.WaitGroup
	)
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	start := time.Now()

	// ConfigMap worker goroutines (each owns a disjoint shard of keys so
	// concurrent bursts hammer rk-apiserver without artificial CAS retries).
	cmPerWorker := cmMutations / cmWorkers
	for w := range cmWorkers {
		wg.Add(1)
		go func(workerID, count int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(1000 + workerID)))
			live := make(map[string]*corev1.ConfigMap, cmPoolPerW)
			names := make([]string, cmPoolPerW)
			for i := range cmPoolPerW {
				names[i] = fmt.Sprintf("cm-w%02d-k%02d", workerID, i)
			}
			for step := range count {
				name := names[rng.Intn(len(names))]
				cur, exists := live[name]
				if !exists {
					cm, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
						ObjectMeta: metav1.ObjectMeta{
							Name: name,
							Labels: map[string]string{
								"worker": fmt.Sprintf("w%02d", workerID),
								"gen":    fmt.Sprintf("g%d", step),
							},
						},
						Data: map[string]string{
							"step": fmt.Sprintf("%d", step),
							"val":  fmt.Sprintf("v-%d-%d", workerID, rng.Intn(100000)),
						},
					}, metav1.CreateOptions{})
					if err != nil {
						recordErr(fmt.Errorf("cm worker %d create %s: %w", workerID, name, err))
						return
					}
					live[name] = cm
					cmCreates.Add(1)
					completed.Add(1)
					continue
				}

				roll := rng.Intn(100)
				switch {
				case roll < 40:
					// Update labels & data.
					upd := cur.DeepCopy()
					if upd.Labels == nil {
						upd.Labels = make(map[string]string)
					}
					upd.Labels["gen"] = fmt.Sprintf("u%d", step)
					if upd.Data == nil {
						upd.Data = make(map[string]string)
					}
					upd.Data["step"] = fmt.Sprintf("%d", step)
					upd.Data["val"] = fmt.Sprintf("u-%d-%d", workerID, rng.Intn(100000))
					next, err := cs.CoreV1().ConfigMaps(ns).Update(ctx, upd, metav1.UpdateOptions{})
					if err != nil {
						recordErr(fmt.Errorf("cm worker %d update %s: %w", workerID, name, err))
						return
					}
					live[name] = next
					cmUpdates.Add(1)
				case roll < 75:
					// MergePatch data & labels.
					patchBody := fmt.Sprintf(
						`{"metadata":{"labels":{"gen":"p%d"}},"data":{"step":"%d","patched":"%d"}}`,
						step, step, rng.Intn(100000),
					)
					next, err := cs.CoreV1().ConfigMaps(ns).Patch(
						ctx, name, types.MergePatchType, []byte(patchBody), metav1.PatchOptions{},
					)
					if err != nil {
						recordErr(fmt.Errorf("cm worker %d patch %s: %w", workerID, name, err))
						return
					}
					live[name] = next
					cmPatches.Add(1)
				default:
					// Delete.
					if err := cs.CoreV1().ConfigMaps(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
						recordErr(fmt.Errorf("cm worker %d delete %s: %w", workerID, name, err))
						return
					}
					delete(live, name)
					cmDeletes.Add(1)
				}
				completed.Add(1)
			}
		}(w, cmPerWorker)
	}

	// Pod worker goroutines (Create / Update / MergePatch / Delete).
	podPerWorker := podMutations / podWorkers
	for w := range podWorkers {
		wg.Add(1)
		go func(workerID, count int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(2000 + workerID)))
			live := make(map[string]*corev1.Pod, podPoolPerW)
			names := make([]string, podPoolPerW)
			for i := range podPoolPerW {
				names[i] = fmt.Sprintf("pod-w%02d-k%02d", workerID, i)
			}
			for step := range count {
				name := names[rng.Intn(len(names))]
				cur, exists := live[name]
				if !exists {
					pod, err := cs.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
						ObjectMeta: metav1.ObjectMeta{
							Name: name,
							Labels: map[string]string{
								"worker": fmt.Sprintf("p%02d", workerID),
								"gen":    fmt.Sprintf("g%d", step),
							},
							Annotations: map[string]string{
								"step": fmt.Sprintf("%d", step),
							},
						},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{Name: "c", Image: "registry.k8s.io/pause:3.10.1"},
							},
						},
					}, metav1.CreateOptions{})
					if err != nil {
						recordErr(fmt.Errorf("pod worker %d create %s: %w", workerID, name, err))
						return
					}
					live[name] = pod
					podCreates.Add(1)
					completed.Add(1)
					continue
				}

				roll := rng.Intn(100)
				switch {
				case roll < 40:
					upd := cur.DeepCopy()
					if upd.Labels == nil {
						upd.Labels = make(map[string]string)
					}
					upd.Labels["gen"] = fmt.Sprintf("u%d", step)
					if upd.Annotations == nil {
						upd.Annotations = make(map[string]string)
					}
					upd.Annotations["step"] = fmt.Sprintf("%d", step)
					next, err := cs.CoreV1().Pods(ns).Update(ctx, upd, metav1.UpdateOptions{})
					if err != nil {
						recordErr(fmt.Errorf("pod worker %d update %s: %w", workerID, name, err))
						return
					}
					live[name] = next
					podUpdates.Add(1)
				case roll < 75:
					patchBody := fmt.Sprintf(
						`{"metadata":{"labels":{"gen":"p%d"},"annotations":{"step":"%d","p":"%d"}}}`,
						step, step, rng.Intn(100000),
					)
					next, err := cs.CoreV1().Pods(ns).Patch(
						ctx, name, types.MergePatchType, []byte(patchBody), metav1.PatchOptions{},
					)
					if err != nil {
						recordErr(fmt.Errorf("pod worker %d patch %s: %w", workerID, name, err))
						return
					}
					live[name] = next
					podPatches.Add(1)
				default:
					if err := cs.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
						recordErr(fmt.Errorf("pod worker %d delete %s: %w", workerID, name, err))
						return
					}
					delete(live, name)
					podDeletes.Add(1)
				}
				completed.Add(1)
			}
		}(w, podPerWorker)
	}

	wg.Wait()
	if firstErr != nil {
		t.Fatalf("mutation worker failed: %v", firstErr)
	}
	if got := completed.Load(); got != totalMutations {
		t.Fatalf("completed mutations = %d, want %d", got, totalMutations)
	}
	mutationElapsed := time.Since(start)

	// Fetch authoritative server state directly from rk-apiserver.
	serverCMs, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("authoritative ConfigMap List: %v", err)
	}
	serverPods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("authoritative Pod List: %v", err)
	}

	wantCM := make(map[string]*corev1.ConfigMap, len(serverCMs.Items))
	for i := range serverCMs.Items {
		cm := serverCMs.Items[i]
		wantCM[cm.Name] = &cm
	}
	wantPod := make(map[string]*corev1.Pod, len(serverPods.Items))
	for i := range serverPods.Items {
		p := serverPods.Items[i]
		wantPod[p.Name] = &p
	}

	// Wait for BOTH informer stores AND async event-handler callbacks to converge
	// to exact server state before asserting final event counts.
	// ConfigMap deletes remove the object directly (1 DELETED event).
	// Pod deletes follow upstream graceful-delete-0 semantics: stamping
	// `deletionTimestamp` + `deletionGracePeriodSeconds=0` (1 MODIFIED event)
	// immediately followed by storage removal (1 DELETED event).
	wantCMAdd := cmCreates.Load()
	wantCMUpd := cmUpdates.Load() + cmPatches.Load()
	wantCMDel := cmDeletes.Load()
	wantPodAdd := podCreates.Load()
	wantPodUpd := podUpdates.Load() + podPatches.Load() + podDeletes.Load()
	wantPodDel := podDeletes.Load()

	var lastDiff string
	convergeDeadline := time.Now().Add(20 * time.Second)
	for {
		cmDiff := diffConfigMapCache(cmInf.GetStore(), wantCM)
		podDiff := diffPodCache(podInf.GetStore(), wantPod)
		cmA, cmU, cmD, cmAnom := cmTracker.summary()
		podA, podU, podD, podAnom := podTracker.summary()
		if len(cmAnom) > 0 {
			t.Fatalf("ConfigMap watch event anomalies (%d): first=%s", len(cmAnom), cmAnom[0])
		}
		if len(podAnom) > 0 {
			t.Fatalf("Pod watch event anomalies (%d): first=%s", len(podAnom), podAnom[0])
		}
		handlersCaughtUp := cmA == wantCMAdd && cmU == wantCMUpd && cmD == wantCMDel &&
			podA == wantPodAdd && podU == wantPodUpd && podD == wantPodDel
		if cmDiff == "" && podDiff == "" && handlersCaughtUp {
			break
		}
		lastDiff = fmt.Sprintf("cmStore=(%s) podStore=(%s) cmEvents=(add=%d/%d upd=%d/%d del=%d/%d) podEvents=(add=%d/%d upd=%d/%d del=%d/%d)",
			cmDiff, podDiff,
			cmA, wantCMAdd, cmU, wantCMUpd, cmD, wantCMDel,
			podA, wantPodAdd, podU, wantPodUpd, podD, wantPodDel)
		if time.Now().After(convergeDeadline) {
			t.Fatalf("informer caches/handlers did not converge within 20s: %s", lastDiff)
		}
		time.Sleep(25 * time.Millisecond)
	}
	totalElapsed := time.Since(start)

	// Re-verify final event stream accounting after convergence (no anomalies or duplicates).
	cmA, cmU, cmD, cmAnom := cmTracker.summary()
	podA, podU, podD, podAnom := podTracker.summary()
	if len(cmAnom) > 0 {
		t.Fatalf("ConfigMap watch event anomalies (%d): first=%s", len(cmAnom), cmAnom[0])
	}
	if len(podAnom) > 0 {
		t.Fatalf("Pod watch event anomalies (%d): first=%s", len(podAnom), podAnom[0])
	}
	if cmA != wantCMAdd || cmU != wantCMUpd || cmD != wantCMDel {
		t.Fatalf("ConfigMap event mismatch: observed (add=%d upd=%d del=%d), want (add=%d upd=%d del=%d)",
			cmA, cmU, cmD, wantCMAdd, wantCMUpd, wantCMDel)
	}
	if podA != wantPodAdd || podU != wantPodUpd || podD != wantPodDel {
		t.Fatalf("Pod event mismatch: observed (add=%d upd=%d del=%d), want (add=%d upd=%d del=%d)",
			podA, podU, podD, wantPodAdd, wantPodUpd, wantPodDel)
	}

	stats := srv.Stats(t)
	if stats.WatchOverflows != 0 {
		t.Fatalf("expected 0 watch overflows during 10k mutation run, got %d", stats.WatchOverflows)
	}

	totalCreates := cmCreates.Load() + podCreates.Load()
	totalUpdates := cmUpdates.Load() + podUpdates.Load()
	totalPatches := cmPatches.Load() + podPatches.Load()
	totalDeletes := cmDeletes.Load() + podDeletes.Load()
	t.Logf("10,000 mutations converged in %v (mutations=%v, %.0f mut/s; creates=%d updates=%d patches=%d deletes=%d; final CMs=%d Pods=%d; watchCalls=%d)",
		totalElapsed.Round(time.Millisecond),
		mutationElapsed.Round(time.Millisecond),
		float64(totalMutations)/mutationElapsed.Seconds(),
		totalCreates, totalUpdates, totalPatches, totalDeletes,
		len(wantCM), len(wantPod), wire.WatchCount(),
	)
}

func diffConfigMapCache(store cache.Store, want map[string]*corev1.ConfigMap) string {
	gotItems := store.List()
	if len(gotItems) != len(want) {
		return fmt.Sprintf("cm count got=%d want=%d", len(gotItems), len(want))
	}
	for _, raw := range gotItems {
		got := raw.(*corev1.ConfigMap)
		w, ok := want[got.Name]
		if !ok {
			return fmt.Sprintf("unexpected cm %s in cache", got.Name)
		}
		if got.ResourceVersion != w.ResourceVersion {
			return fmt.Sprintf("cm %s rv got=%s want=%s", got.Name, got.ResourceVersion, w.ResourceVersion)
		}
		if got.UID != w.UID {
			return fmt.Sprintf("cm %s uid got=%s want=%s", got.Name, got.UID, w.UID)
		}
		if !reflect.DeepEqual(got.Labels, w.Labels) {
			return fmt.Sprintf("cm %s labels got=%v want=%v", got.Name, got.Labels, w.Labels)
		}
		if !reflect.DeepEqual(got.Data, w.Data) {
			return fmt.Sprintf("cm %s data got=%v want=%v", got.Name, got.Data, w.Data)
		}
	}
	return ""
}

func diffPodCache(store cache.Store, want map[string]*corev1.Pod) string {
	gotItems := store.List()
	if len(gotItems) != len(want) {
		return fmt.Sprintf("pod count got=%d want=%d", len(gotItems), len(want))
	}
	for _, raw := range gotItems {
		got := raw.(*corev1.Pod)
		w, ok := want[got.Name]
		if !ok {
			return fmt.Sprintf("unexpected pod %s in cache", got.Name)
		}
		if got.ResourceVersion != w.ResourceVersion {
			return fmt.Sprintf("pod %s rv got=%s want=%s", got.Name, got.ResourceVersion, w.ResourceVersion)
		}
		if got.UID != w.UID {
			return fmt.Sprintf("pod %s uid got=%s want=%s", got.Name, got.UID, w.UID)
		}
		if !reflect.DeepEqual(got.Labels, w.Labels) {
			return fmt.Sprintf("pod %s labels got=%v want=%v", got.Name, got.Labels, w.Labels)
		}
		if !reflect.DeepEqual(got.Annotations, w.Annotations) {
			return fmt.Sprintf("pod %s annotations got=%v want=%v", got.Name, got.Annotations, w.Annotations)
		}
		if got.Status.Phase != w.Status.Phase {
			return fmt.Sprintf("pod %s phase got=%s want=%s", got.Name, got.Status.Phase, w.Status.Phase)
		}
	}
	return ""
}
