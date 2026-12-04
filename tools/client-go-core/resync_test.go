package clientgocore

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
)

// TestSharedInformerResync verifies that periodic SharedInformer resync fires
// cleanly across cached objects with zero spurious server writes and zero cache
// drift.
func TestSharedInformerResync(t *testing.T) {
	srv := StartHarness(t, HarnessOptions{})
	cs, wire := srv.ProtobufClientset(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const ns = "resync-ns"
	const numObjects = 12
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: ns},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create namespace %s: %v", ns, err)
	}

	expected := make(map[string]string, numObjects)
	for i := range numObjects {
		name := fmt.Sprintf("cm-%02d", i)
		cm, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:   name,
				Labels: map[string]string{"resync": "true"},
			},
			Data: map[string]string{"idx": fmt.Sprintf("%d", i)},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		expected[name] = cm.ResourceVersion
	}

	const resyncPeriod = 1 * time.Second
	factory := informers.NewSharedInformerFactoryWithOptions(
		cs,
		resyncPeriod,
		informers.WithNamespace(ns),
	)
	cmInformer := factory.Core().V1().ConfigMaps().Informer()

	var (
		mu             sync.Mutex
		resyncPerKey   = make(map[string]int, numObjects)
		totalResyncs   atomic.Int64
		spuriousChange atomic.Int64
	)
	if _, err := cmInformer.AddEventHandlerWithResyncPeriod(cache.ResourceEventHandlerFuncs{
		UpdateFunc: func(oldObj, newObj any) {
			oldCM, ok1 := oldObj.(*corev1.ConfigMap)
			newCM, ok2 := newObj.(*corev1.ConfigMap)
			if !ok1 || !ok2 {
				return
			}
			if oldCM.ResourceVersion != newCM.ResourceVersion {
				spuriousChange.Add(1)
				return
			}
			mu.Lock()
			resyncPerKey[newCM.Name]++
			mu.Unlock()
			totalResyncs.Add(1)
		},
	}, resyncPeriod); err != nil {
		t.Fatalf("AddEventHandlerWithResyncPeriod: %v", err)
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), cmInformer.HasSynced) {
		t.Fatalf("SharedInformer failed to sync")
	}

	// Snapshot server revision and write count right after sync.
	writesBefore := wire.WriteCount()
	statsBefore := srv.Stats(t)

	// Wait until every object has been resynced at least 3 times.
	deadline := time.Now().Add(10 * time.Second)
	for {
		mu.Lock()
		minCount := 1 << 30
		if len(resyncPerKey) < numObjects {
			minCount = 0
		} else {
			for _, c := range resyncPerKey {
				if c < minCount {
					minCount = c
				}
			}
		}
		mu.Unlock()
		if minCount >= 3 {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			snapshot := maps.Clone(resyncPerKey)
			mu.Unlock()
			t.Fatalf("timed out waiting for >=3 resync cycles per object; totalResyncs=%d perKey=%v",
				totalResyncs.Load(), snapshot)
		}
		time.Sleep(50 * time.Millisecond)
	}

	writesAfter := wire.WriteCount()
	statsAfter := srv.Stats(t)
	if writesAfter != writesBefore {
		t.Fatalf("resync triggered %d spurious server writes", writesAfter-writesBefore)
	}
	if statsAfter.Rev != statsBefore.Rev {
		t.Fatalf("server revision drifted during resync: before=%s after=%s", statsBefore.Rev, statsAfter.Rev)
	}
	if spuriousChange.Load() != 0 {
		t.Fatalf("observed %d unexpected RV changes during idle resync", spuriousChange.Load())
	}

	// Verify local cache matches server state identically.
	items := cmInformer.GetStore().List()
	if len(items) != numObjects {
		t.Fatalf("cache size drifted: got %d want %d", len(items), numObjects)
	}
	for _, raw := range items {
		cm := raw.(*corev1.ConfigMap)
		if wantRV := expected[cm.Name]; cm.ResourceVersion != wantRV {
			t.Fatalf("cache drift for %s: got rv=%s want=%s", cm.Name, cm.ResourceVersion, wantRV)
		}
	}
	t.Logf("SharedInformer resync verified: %d total resync callbacks across %d objects, 0 server writes, 0 drift",
		totalResyncs.Load(), numObjects)
}
