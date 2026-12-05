package clientgocore

import (
	"context"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	clientfeatures "k8s.io/client-go/features"
	featuretesting "k8s.io/client-go/features/testing"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
)

// TestWatchListStreamingAndBookmarks exercises KEP-3157 WatchList streaming
// (`sendInitialEvents=true`) and `allowWatchBookmarks=true`:
//  1. Direct WatchList stream verifying initial snapshot ADDED events,
//     `k8s.io/initial-events-end` bookmark delivery, seamless transition to
//     live watch events, and periodic progress bookmark advancement.
//  2. `client-go` SharedInformer with `WatchListClient=true`, verifying via
//     WireInspector that `client-go` uses streaming WatchList rather than
//     chunked LIST and converges to exact server state.
func TestWatchListStreamingAndBookmarks(t *testing.T) {
	t.Run("DirectWatchListAndPeriodicBookmarks", func(t *testing.T) {
		srv := StartHarness(t, HarnessOptions{BookmarkIntervalMs: 250})
		cs, wire := srv.ProtobufClientset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const ns = "watchlist-direct"
		const seedCount = 40
		if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace: %v", err)
		}

		expectedSeeds := make(map[string]string, seedCount)
		var maxSeedRV uint64
		for i := range seedCount {
			cm, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:   fmt.Sprintf("wl-%03d", i),
					Labels: map[string]string{"match": "yes"},
				},
				Data: map[string]string{"k": fmt.Sprintf("%d", i)},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("seed wl-%03d: %v", i, err)
			}
			rv := parseRV(cm.ResourceVersion)
			if rv == 0 {
				t.Fatalf("seed %s had zero/invalid resourceVersion %q", cm.Name, cm.ResourceVersion)
			}
			if rv > maxSeedRV {
				maxSeedRV = rv
			}
			expectedSeeds[cm.Name] = cm.ResourceVersion
		}

		wire.Reset()
		w, err := cs.CoreV1().ConfigMaps(ns).Watch(ctx, metav1.ListOptions{
			LabelSelector:        "match=yes",
			SendInitialEvents:    ptr.To(true),
			AllowWatchBookmarks:  true,
			ResourceVersionMatch: metav1.ResourceVersionMatchNotOlderThan,
		})
		if err != nil {
			t.Fatalf("WatchList start failed: %v", err)
		}
		defer w.Stop()

		// 1. Receive all 40 initial ADDED events followed by the initial-events-end BOOKMARK.
		initialSeen := make(map[string]string, seedCount)
		var initialEndRV, maxStreamedSeedRV uint64
		deadline := time.After(10 * time.Second)
	initialLoop:
		for {
			select {
			case ev, ok := <-w.ResultChan():
				if !ok {
					t.Fatalf("WatchList stream closed before initial-events-end bookmark (seen=%d)", len(initialSeen))
				}
				switch ev.Type {
				case watch.Added:
					cm, ok := ev.Object.(*corev1.ConfigMap)
					if !ok {
						t.Fatalf("expected *ConfigMap on ADDED, got %T", ev.Object)
					}
					if prevRV, dup := initialSeen[cm.Name]; dup {
						t.Fatalf("duplicate initial WatchList ADDED event for %s before initial-events-end (prevRV=%s dupRV=%s)",
							cm.Name, prevRV, cm.ResourceVersion)
					}
					wantRV, ok := expectedSeeds[cm.Name]
					if !ok {
						t.Fatalf("unexpected item %s (rv=%s) during WatchList initial snapshot", cm.Name, cm.ResourceVersion)
					}
					if cm.ResourceVersion != wantRV {
						t.Fatalf("initial WatchList item %s rv=%s want=%s", cm.Name, cm.ResourceVersion, wantRV)
					}
					if rv := parseRV(cm.ResourceVersion); rv > maxStreamedSeedRV {
						maxStreamedSeedRV = rv
					}
					initialSeen[cm.Name] = cm.ResourceVersion
				case watch.Bookmark:
					cm, ok := ev.Object.(*corev1.ConfigMap)
					if !ok {
						t.Fatalf("expected *ConfigMap on BOOKMARK, got %T", ev.Object)
					}
					if cm.Annotations[metav1.InitialEventsAnnotationKey] == "true" {
						initialEndRV = parseRV(cm.ResourceVersion)
						break initialLoop
					}
					t.Fatalf("received non-initial-end bookmark before initial snapshot completed: %+v", cm.ObjectMeta)
				default:
					t.Fatalf("unexpected event type %q during WatchList initial phase: %#v", ev.Type, ev.Object)
				}
			case <-deadline:
				t.Fatalf("timed out waiting for initial-events-end bookmark (seen=%d/%d)", len(initialSeen), seedCount)
			}
		}

		if len(initialSeen) != len(expectedSeeds) {
			t.Fatalf("expected %d initial ADDED events before bookmark, got %d", len(expectedSeeds), len(initialSeen))
		}
		for name, wantRV := range expectedSeeds {
			if gotRV, ok := initialSeen[name]; !ok || gotRV != wantRV {
				t.Fatalf("initial WatchList snapshot mismatch for %s: got rv=%q (present=%v), want rv=%q",
					name, gotRV, ok, wantRV)
			}
		}
		if maxStreamedSeedRV == 0 || maxStreamedSeedRV != maxSeedRV {
			t.Fatalf("max streamed seed RV=%d did not match max created seed RV=%d", maxStreamedSeedRV, maxSeedRV)
		}
		if initialEndRV == 0 {
			t.Fatalf("initial-events-end bookmark had zero/invalid resourceVersion")
		}
		if initialEndRV < maxStreamedSeedRV {
			t.Fatalf("initial-events-end bookmark RV=%d is stale: want >= maxSeedRV=%d", initialEndRV, maxStreamedSeedRV)
		}

		// 2. Verify live watch event arrives seamlessly after initial-events-end.
		liveCM, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "wl-live-added",
				Labels: map[string]string{"match": "yes"},
			},
			Data: map[string]string{"live": "1"},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create live cm: %v", err)
		}

		waitForLive := time.After(5 * time.Second)
		gotLive := false
		for !gotLive {
			select {
			case ev, ok := <-w.ResultChan():
				if !ok {
					t.Fatalf("watch closed while waiting for live ADDED event")
				}
				if ev.Type == watch.Added {
					cm := ev.Object.(*corev1.ConfigMap)
					if cm.Name == liveCM.Name && cm.ResourceVersion == liveCM.ResourceVersion {
						gotLive = true
					}
				}
			case <-waitForLive:
				t.Fatalf("timed out waiting for live ADDED event after initial-events-end")
			}
		}

		// 3. Create a non-matching ConfigMap in the same namespace so the server's
		//    high-water revision advances past `liveCM.ResourceVersion` without
		//    emitting a data event to this selector-filtered watch; then verify a
		//    periodic progress BOOKMARK advances past `liveCM.ResourceVersion`.
		filteredOut, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "wl-filtered-out",
				Labels: map[string]string{"match": "no"},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create filtered-out cm: %v", err)
		}
		filteredRV := parseRV(filteredOut.ResourceVersion)

		var (
			progressBookmarks int
			lastBookmarkRV    uint64
		)
		bmDeadline := time.After(5 * time.Second)
		for progressBookmarks < 2 || lastBookmarkRV < filteredRV {
			select {
			case ev, ok := <-w.ResultChan():
				if !ok {
					t.Fatalf("watch closed while waiting for periodic progress bookmarks")
				}
				if ev.Type == watch.Bookmark {
					cm := ev.Object.(*corev1.ConfigMap)
					if cm.Annotations[metav1.InitialEventsAnnotationKey] == "true" {
						t.Fatalf("received duplicate initial-events-end bookmark")
					}
					rv := parseRV(cm.ResourceVersion)
					if rv < lastBookmarkRV {
						t.Fatalf("progress bookmark RV moved backwards: prev=%d cur=%d", lastBookmarkRV, rv)
					}
					lastBookmarkRV = rv
					progressBookmarks++
				} else if ev.Type == watch.Added || ev.Type == watch.Modified || ev.Type == watch.Deleted {
					cm := ev.Object.(*corev1.ConfigMap)
					if cm.Name == "wl-filtered-out" {
						t.Fatalf("label-filtered object leaked onto watch stream")
					}
				}
			case <-bmDeadline:
				t.Fatalf("timed out waiting for periodic bookmark advancement (count=%d lastRV=%d want>=%d)",
					progressBookmarks, lastBookmarkRV, filteredRV)
			}
		}

		t.Logf("direct WatchList verified: %d initial ADDED + initial-events-end (rv=%d) + live event + %d periodic bookmarks advancing to rv=%d",
			len(initialSeen), initialEndRV, progressBookmarks, lastBookmarkRV)
	})

	t.Run("ClientGoWatchListInformer", func(t *testing.T) {
		featuretesting.SetFeatureDuringTest(t, clientfeatures.WatchListClient, true)

		srv := StartHarness(t, HarnessOptions{BookmarkIntervalMs: 250})
		// Separate admin client (seeding, mutations, authoritative verification LIST)
		// from the informer's inspected client so WireInspector counts ONLY informer traffic.
		adminCS, _ := srv.ProtobufClientset(t)
		infCS, infWire := srv.ProtobufClientset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const ns = "watchlist-informer"
		const seedCount = 30
		if _, err := adminCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace: %v", err)
		}

		for i := range seedCount {
			_, err := adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("inf-wl-%03d", i)},
				Data:       map[string]string{"v": fmt.Sprintf("%d", i)},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("seed inf-wl-%03d: %v", i, err)
			}
		}

		infWire.Reset()
		factory := informers.NewSharedInformerFactoryWithOptions(infCS, 0, informers.WithNamespace(ns))
		cmInf := factory.Core().V1().ConfigMaps().Informer()

		factory.Start(ctx.Done())
		if !cache.WaitForCacheSync(ctx.Done(), cmInf.HasSynced) {
			t.Fatalf("WatchList SharedInformer failed to sync")
		}

		assertNoPlainLists := func(phase string) {
			t.Helper()
			recs := infWire.Records()
			sawWatchList := false
			plainListCalls := 0
			for _, r := range recs {
				if r.IsWatch && r.SendInitial && r.AllowBookmarks {
					sawWatchList = true
				}
				if r.Method == "GET" && !r.IsWatch {
					plainListCalls++
				}
			}
			if !sawWatchList {
				t.Fatalf("[%s] expected SharedInformer with WatchListClient=true to issue sendInitialEvents=true&allowWatchBookmarks=true watch; records=%+v", phase, recs)
			}
			if plainListCalls != 0 || infWire.ListCount() != 0 {
				t.Fatalf("[%s] expected 0 fallback plain LIST calls under WatchListClient=true, saw plainListCalls=%d listCount=%d",
					phase, plainListCalls, infWire.ListCount())
			}
		}

		// Confirm via WireInspector that client-go used WatchList (`sendInitialEvents=true`)
		// with `allowWatchBookmarks=true` and performed ZERO plain LIST requests.
		assertNoPlainLists("initial-sync")
		if got := len(cmInf.GetStore().List()); got != seedCount {
			t.Fatalf("WatchList informer synced %d items, want %d", got, seedCount)
		}

		// Mutate after sync using the separate admin client and confirm live convergence.
		if _, err := adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "inf-wl-live"},
			Data:       map[string]string{"v": "live"},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create live cm: %v", err)
		}
		if err := adminCS.CoreV1().ConfigMaps(ns).Delete(ctx, "inf-wl-000", metav1.DeleteOptions{}); err != nil {
			t.Fatalf("delete inf-wl-000: %v", err)
		}

		serverList, err := adminCS.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("authoritative List: %v", err)
		}
		want := make(map[string]*corev1.ConfigMap, len(serverList.Items))
		for i := range serverList.Items {
			cm := serverList.Items[i]
			want[cm.Name] = &cm
		}

		deadline := time.Now().Add(10 * time.Second)
		for {
			if diff := diffConfigMapCache(cmInf.GetStore(), want); diff == "" {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("WatchList informer did not converge after live mutations: %s", diff)
			}
			time.Sleep(25 * time.Millisecond)
		}

		// Re-assert 0 plain LIST requests through final convergence (no fallback LIST!).
		assertNoPlainLists("post-convergence")
		t.Logf("client-go WatchListClient SharedInformer verified: 0 plain LIST calls through final convergence, streamed %d initial + live mutations cleanly", seedCount)
	})
}
