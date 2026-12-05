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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	clientfeatures "k8s.io/client-go/features"
	featuretesting "k8s.io/client-go/features/testing"
	"k8s.io/client-go/tools/cache"
)

// TestPaginationAnd410RelistRecovery exercises:
//  1. Multi-page LIST with `limit` + `continue` (exact snapshot isolation,
//     monotonic RemainingItemCount, zero duplicates/gaps) and `410 Expired` on
//     compacted `continue` tokens.
//  2. Active `client-go` Reflector receiving `410 Gone` after server
//     compaction and automatically relisting to converge to exact server state.
//  3. Active watch queue overflow producing `410 Gone` mid-stream.
func TestPaginationAnd410RelistRecovery(t *testing.T) {
	t.Run("MultiPageListAndExpiredContinue", func(t *testing.T) {
		srv := StartHarness(t, HarnessOptions{})
		cs, _ := srv.ProtobufClientset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const ns = "page-ns"
		const totalItems = 75
		const pageSize = 10
		if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace: %v", err)
		}

		seeded := make(map[string]*corev1.ConfigMap, totalItems)
		for i := range totalItems {
			cm, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("item-%03d", i)},
				Data:       map[string]string{"v": fmt.Sprintf("%d", i)},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("create item-%03d: %v", i, err)
			}
			seeded[cm.Name] = cm
		}

		var (
			seen           = make(map[string]*corev1.ConfigMap, totalItems)
			cont           string
			snapRV         string
			pageCount      int
			mutatedMid     bool
			updatedTarget  string
			updatedOrigRV  string
			updatedOrigVal string
			updatedAfterRV string
		)
		for {
			list, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{
				Limit:    pageSize,
				Continue: cont,
			})
			if err != nil {
				t.Fatalf("page %d LIST failed: %v", pageCount, err)
			}
			pageCount++
			if snapRV == "" {
				snapRV = list.ResourceVersion
			} else if list.ResourceVersion != snapRV {
				t.Fatalf("page %d broke snapshot isolation: rv=%s want=%s", pageCount, list.ResourceVersion, snapRV)
			}
			for i := range list.Items {
				cm := list.Items[i]
				if _, dup := seen[cm.Name]; dup {
					t.Fatalf("duplicate item %s across pages", cm.Name)
				}
				seen[cm.Name] = &cm
			}

			// Mutate after page 1 (BOTH create a new object AND update an unread
			// object belonging to a later page) to verify subsequent pages stay
			// strictly pinned to snapRV.
			if !mutatedMid && list.Continue != "" {
				mutatedMid = true
				_, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: "item-999-after-page1"},
					Data:       map[string]string{"v": "late"},
				}, metav1.CreateOptions{})
				if err != nil {
					t.Fatalf("concurrent create during paging: %v", err)
				}

				for i := totalItems - 1; i >= 0; i-- {
					cand := fmt.Sprintf("item-%03d", i)
					if _, alreadyRead := seen[cand]; !alreadyRead {
						updatedTarget = cand
						break
					}
				}
				if updatedTarget == "" {
					t.Fatalf("could not find an unread item after page 1")
				}
				orig := seeded[updatedTarget]
				updatedOrigRV = orig.ResourceVersion
				updatedOrigVal = orig.Data["v"]

				upd := orig.DeepCopy()
				upd.Data["v"] = "mutated-after-page1"
				after, err := cs.CoreV1().ConfigMaps(ns).Update(ctx, upd, metav1.UpdateOptions{})
				if err != nil {
					t.Fatalf("concurrent in-place update of %s during paging: %v", updatedTarget, err)
				}
				if after.ResourceVersion == updatedOrigRV || after.Data["v"] != "mutated-after-page1" {
					t.Fatalf("expected in-place update of %s to change rv and data: origRV=%s afterRV=%s data=%v",
						updatedTarget, updatedOrigRV, after.ResourceVersion, after.Data)
				}
				updatedAfterRV = after.ResourceVersion
			}

			if list.Continue == "" {
				break
			}
			if list.RemainingItemCount == nil {
				t.Fatalf("page %d missing RemainingItemCount while Continue is non-empty", pageCount)
			}
			wantRem := int64(totalItems - len(seen))
			if *list.RemainingItemCount != wantRem {
				t.Fatalf("page %d RemainingItemCount=%d want=%d", pageCount, *list.RemainingItemCount, wantRem)
			}
			cont = list.Continue
		}

		if pageCount != 8 {
			t.Fatalf("expected 8 pages for 75 items with limit=10, got %d", pageCount)
		}
		if len(seen) != totalItems {
			t.Fatalf("expected %d unique items from pinned snapshot, got %d", totalItems, len(seen))
		}
		if _, leaked := seen["item-999-after-page1"]; leaked {
			t.Fatalf("concurrent write leaked into pinned pagination snapshot")
		}
		gotMutated, ok := seen[updatedTarget]
		if !ok {
			t.Fatalf("in-place updated target %s missing from paginated snapshot", updatedTarget)
		}
		if gotMutated.ResourceVersion != updatedOrigRV || gotMutated.Data["v"] != updatedOrigVal {
			t.Fatalf("pagination snapshot isolation broken for in-place updated %s: got rv=%s data[v]=%q, want original rv=%s data[v]=%q (post-update rv=%s)",
				updatedTarget, gotMutated.ResourceVersion, gotMutated.Data["v"], updatedOrigRV, updatedOrigVal, updatedAfterRV)
		}
		for name, orig := range seeded {
			got, ok := seen[name]
			if !ok {
				t.Fatalf("seeded item %s missing from paginated snapshot", name)
			}
			if got.ResourceVersion != orig.ResourceVersion || got.Data["v"] != orig.Data["v"] {
				t.Fatalf("paginated item %s drifted from snapshot: got (rv=%s v=%q), want (rv=%s v=%q)",
					name, got.ResourceVersion, got.Data["v"], orig.ResourceVersion, orig.Data["v"])
			}
		}

		// Verify 410 Expired on compacted continue token.
		p1, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{Limit: 10})
		if err != nil || p1.Continue == "" {
			t.Fatalf("initial page for expiry check failed: err=%v continue=%q", err, p1.Continue)
		}
		// Advance head revision and compact so p1's snapshot revision is below floor.
		if _, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "item-compact-trigger"},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create compact trigger: %v", err)
		}
		srv.Compact(t)

		_, err = cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{
			Limit:    10,
			Continue: p1.Continue,
		})
		if !apierrors.IsResourceExpired(err) {
			t.Fatalf("expected 410 ResourceExpired for compacted continue token, got: %v", err)
		}
		t.Logf("pagination verified: 8 snapshot-isolated pages (75 items, exact RemainingItemCount) + 410 on compacted continue token")
	})

	t.Run("ActiveReflector410GoneRelistRecovery", func(t *testing.T) {
		// Explicitly disable WatchListClient so Reflector uses classic LIST+WATCH
		// and we can assert listCalls transitions from 1 -> exactly 2 on 410 recovery.
		featuretesting.SetFeatureDuringTest(t, clientfeatures.WatchListClient, false)

		srv := StartHarness(t, HarnessOptions{})
		// Separate admin client (seeding, mutations, authoritative verification LIST)
		// from the Reflector's inspected client so reflWire tracks ONLY Reflector traffic.
		adminCS, _ := srv.ProtobufClientset(t)
		reflCS, reflWire := srv.ProtobufClientset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		const ns = "relist-ns"
		if _, err := adminCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace: %v", err)
		}

		for i := range 20 {
			_, err := adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cm-%02d", i)},
				Data:       map[string]string{"v": "v1"},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("seed cm-%02d: %v", i, err)
			}
		}

		// Wrap a real Reflector's ListerWatcher so that right before its first
		// WATCH(resourceVersion=rv1) call, mutations are applied and the store
		// is compacted past `rv1`. That forces rk-apiserver to deliver a real
		// `410 Gone` WatchEvent ERROR on the Reflector's watch, triggering
		// client-go's automatic relist and convergence.
		var (
			listCalls              atomic.Int64
			watchSeq               atomic.Int64
			saw410WatchErr         atomic.Int64
			sawPostRecoveryOnWatch atomic.Bool
			postRecoveryWatchRV    atomic.Value
			compactOnce            sync.Once
			compactErrMu           sync.Mutex
			compactErr             error
		)
		setCompactErr := func(err error) {
			compactErrMu.Lock()
			if compactErr == nil {
				compactErr = err
			}
			compactErrMu.Unlock()
		}

		reflWire.Reset()
		lw := &cache.ListWatch{
			ListWithContextFunc: func(lctx context.Context, opts metav1.ListOptions) (runtime.Object, error) {
				listCalls.Add(1)
				return reflCS.CoreV1().ConfigMaps(ns).List(lctx, opts)
			},
			WatchFuncWithContext: func(wctx context.Context, opts metav1.ListOptions) (watch.Interface, error) {
				watchIdx := watchSeq.Add(1)
				compactOnce.Do(func() {
					// Apply mutations (deletes, updates, creates) and compact past
					// `opts.ResourceVersion` so the immediately following Watch call
					// hits `410 Expired` on rk-apiserver.
					for i := range 5 {
						name := fmt.Sprintf("cm-%02d", i)
						if err := adminCS.CoreV1().ConfigMaps(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
							setCompactErr(fmt.Errorf("delete %s: %w", name, err))
							return
						}
					}
					for i := 5; i < 12; i++ {
						name := fmt.Sprintf("cm-%02d", i)
						cm, err := adminCS.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
						if err != nil {
							setCompactErr(fmt.Errorf("get %s: %w", name, err))
							return
						}
						cm.Data["v"] = "v2-after-compact"
						if _, err := adminCS.CoreV1().ConfigMaps(ns).Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
							setCompactErr(fmt.Errorf("update %s: %w", name, err))
							return
						}
					}
					for i := 20; i < 30; i++ {
						_, err := adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
							ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cm-%02d", i)},
							Data:       map[string]string{"v": "created-offline"},
						}, metav1.CreateOptions{})
						if err != nil {
							setCompactErr(fmt.Errorf("create cm-%02d: %w", i, err))
							return
						}
					}
					compactRes := srv.Compact(t)
					t.Logf("compacted store to %s (reflector watching stale rv=%s)", compactRes.Compacted, opts.ResourceVersion)
				})

				w, err := reflCS.CoreV1().ConfigMaps(ns).Watch(wctx, opts)
				if err != nil {
					if apierrors.IsResourceExpired(err) {
						saw410WatchErr.Add(1)
					}
					return nil, err
				}
				return &observingWatch{
					inner: w,
					onEvent: func(ev watch.Event) {
						switch ev.Type {
						case watch.Error:
							if st, ok := ev.Object.(*metav1.Status); ok && st.Code == http.StatusGone {
								saw410WatchErr.Add(1)
							}
						case watch.Added:
							if watchIdx >= 2 {
								if cm, ok := ev.Object.(*corev1.ConfigMap); ok && cm.Name == "cm-post-recovery" {
									postRecoveryWatchRV.Store(cm.ResourceVersion)
									sawPostRecoveryOnWatch.Store(true)
								}
							}
						}
					},
				}, nil
			},
		}

		store := cache.NewStore(cache.MetaNamespaceKeyFunc)
		reflector := cache.NewReflectorWithOptions(lw, &corev1.ConfigMap{}, store, cache.ReflectorOptions{
			Name: "relist-410-reflector",
		})

		go reflector.Run(ctx.Done())

		// Wait for Reflector to observe 410, re-list, establish the replacement watch,
		// and converge to all 25 items.
		deadline := time.Now().Add(15 * time.Second)
		for {
			compactErrMu.Lock()
			cerr := compactErr
			compactErrMu.Unlock()
			if cerr != nil {
				t.Fatalf("offline mutation setup failed: %v", cerr)
			}
			if saw410WatchErr.Load() >= 1 && listCalls.Load() == 2 && watchSeq.Load() >= 2 && len(store.List()) == 25 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("Reflector failed to recover from 410 Gone: saw410=%d listCalls=%d watchSeq=%d storeLen=%d",
					saw410WatchErr.Load(), listCalls.Load(), watchSeq.Load(), len(store.List()))
			}
			time.Sleep(25 * time.Millisecond)
		}

		// Perform one more live mutation post-recovery via adminCS to prove live watch resumed cleanly.
		postCM, err := adminCS.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "cm-post-recovery"},
			Data:       map[string]string{"v": "live"},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("post-recovery create: %v", err)
		}

		serverList, err := adminCS.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("final server List: %v", err)
		}
		want := make(map[string]*corev1.ConfigMap, len(serverList.Items))
		for i := range serverList.Items {
			cm := serverList.Items[i]
			want[cm.Name] = &cm
		}

		deadline = time.Now().Add(10 * time.Second)
		for {
			if diff := diffConfigMapCache(store, want); diff == "" {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("post-410 cache mismatch: %s", diff)
			}
			time.Sleep(25 * time.Millisecond)
		}

		// Strictly assert the Reflector's inspected client issued EXACTLY 2 LISTs
		// (initial + 410 relist, NO 3rd fallback LIST) and received cm-post-recovery
		// directly on the replacement watch stream.
		if got := listCalls.Load(); got != 2 {
			t.Fatalf("expected Reflector to issue exactly 2 LIST calls (initial + 410 relist), got %d", got)
		}
		if got := reflWire.ListCount(); got != 2 {
			t.Fatalf("expected Reflector WireInspector ListCount == 2 (no 3rd fallback LIST), got %d", got)
		}
		if !sawPostRecoveryOnWatch.Load() {
			t.Fatalf("expected cm-post-recovery to arrive on the replacement watch stream, not via fallback LIST")
		}
		if gotRV, _ := postRecoveryWatchRV.Load().(string); gotRV != postCM.ResourceVersion {
			t.Fatalf("cm-post-recovery watch RV=%q want=%q", gotRV, postCM.ResourceVersion)
		}
		t.Logf("Reflector 410 Gone recovery verified: saw410=%d listCalls=%d wireListCount=%d watchCalls=%d finalItems=%d",
			saw410WatchErr.Load(), listCalls.Load(), reflWire.ListCount(), reflWire.WatchCount(), len(want))
	})

	t.Run("SlowWatchQueueOverflowProduces410", func(t *testing.T) {
		// Configure a tiny per-watcher queue (8 events) so a burst against a
		// stalled consumer deterministically triggers 410 Gone mid-stream.
		srv := StartHarness(t, HarnessOptions{WatchQueueCapacity: 8})
		cs, _ := srv.ProtobufClientset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		const ns = "overflow-ns"
		if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create namespace: %v", err)
		}

		list, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("initial list: %v", err)
		}
		w, err := cs.CoreV1().ConfigMaps(ns).Watch(ctx, metav1.ListOptions{
			ResourceVersion: list.ResourceVersion,
		})
		if err != nil {
			t.Fatalf("start watch: %v", err)
		}
		defer w.Stop()

		// Burst 64 KiB ConfigMaps without draining `w.ResultChan()` until the
		// HTTP/2 stream receive window (~4 MiB), server's 64-frame watch channel,
		// and 8-event store queue saturate and trigger deterministic 410 overflow.
		blob := strings.Repeat("x", 64*1024)
		for i := range 300 {
			_, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("burst-%03d", i)},
				Data:       map[string]string{"payload": blob},
			}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("burst create %d: %v", i, err)
			}
			if i%16 == 15 && srv.Stats(t).WatchOverflows > 0 {
				break
			}
		}
		if ov := srv.Stats(t).WatchOverflows; ov == 0 {
			t.Fatalf("expected WatchOverflows > 0 after saturating slow consumer, got 0")
		}

		// Drain watch until we receive the terminal 410 Gone ERROR event.
		saw410 := false
		timeout := time.After(10 * time.Second)
	drain:
		for {
			select {
			case ev, ok := <-w.ResultChan():
				if !ok {
					break drain
				}
				if ev.Type == watch.Error {
					if st, ok := ev.Object.(*metav1.Status); ok && st.Code == http.StatusGone {
						saw410 = true
						break drain
					}
					t.Fatalf("expected 410 Gone Status in watch.Error, got: %#v", ev.Object)
				}
			case <-timeout:
				t.Fatalf("timed out waiting for 410 Gone overflow error")
			}
		}
		if !saw410 {
			t.Fatalf("watch closed without delivering 410 Gone error on queue overflow")
		}
		t.Logf("mid-stream slow-consumer watch overflow delivered 410 Gone cleanly (overflows=%d)",
			srv.Stats(t).WatchOverflows)
	})
}

type observingWatch struct {
	inner   watch.Interface
	onEvent func(watch.Event)
	out     chan watch.Event
	once    sync.Once
}

func (o *observingWatch) Stop() { o.inner.Stop() }

func (o *observingWatch) ResultChan() <-chan watch.Event {
	o.once.Do(func() {
		o.out = make(chan watch.Event)
		go func() {
			defer close(o.out)
			for ev := range o.inner.ResultChan() {
				if o.onEvent != nil {
					o.onEvent(ev)
				}
				o.out <- ev
			}
		}()
	})
	return o.out
}
