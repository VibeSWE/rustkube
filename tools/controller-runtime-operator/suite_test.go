package operator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/cache"
	widgetv1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	widgetv1alpha1 "rustkube.dev/tools/controller-runtime-operator/api/v1alpha1"
	"rustkube.dev/tools/controller-runtime-operator/controllers"
	"rustkube.dev/tools/controller-runtime-operator/webhooks"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

func TestControllerRuntimeOperatorEndToEnd(t *testing.T) {
	ctrl.SetLogger(zap.New(zap.UseDevMode(true)))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	srv := StartShippedServer(t)
	cfg := srv.RESTConfig(t)
	scheme := buildOperatorScheme(t)

	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("build kubernetes clientset: %v", err)
	}
	const testNS = "operator-e2e"
	ensureNamespace(ctx, t, cs, testNS)

	// The operator's HTTPS webhook server (conversion + admission) listens on
	// a host address the shipped server's webhook destination policy accepts.
	webhookHost := webhookHostIP(t)
	webhookPort := pickFreePort(t, webhookHost)
	certDir, caBundle := generateWebhookTLS(t, webhookHost)
	var tlsHandshakes atomic.Int64
	webhookBaseURL := "https://" + net.JoinHostPort(webhookHost, strconv.Itoa(webhookPort))

	// Install multi-version Widget CRD (with live conversion webhook URL + caBundle)
	// and WidgetChild CRD before starting the manager so discovery/informers see them.
	installCRDs(ctx, t, cfg, webhookBaseURL+webhooks.ConvertPath, caBundle)

	mgr := newTestManager(t, cfg, scheme, ctrl.Options{
		WebhookServer: newWebhookServer(webhookHost, webhookPort, certDir, srv.CAPEM, &tlsHandshakes),
		Cache: ctrlcache.Options{
			DefaultNamespaces: map[string]ctrlcache.Config{
				testNS: {},
			},
		},
	})

	wh := &webhooks.WidgetWebhook{}
	if err := wh.SetupWebhookWithManager(mgr); err != nil {
		t.Fatalf("setup Widget webhooks: %v", err)
	}

	reconciler := controllers.NewWidgetReconciler(mgr.GetClient(), mgr.GetScheme(), "primary-operator")
	if err := reconciler.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup WidgetReconciler: %v", err)
	}

	secretMetaWatcher := controllers.NewMetadataWatcherReconciler(
		mgr.GetClient(),
		"secret-metadata-watcher",
		schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Secret"},
	)
	if err := secretMetaWatcher.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup Secret MetadataWatcherReconciler: %v", err)
	}

	widgetMetaWatcher := controllers.NewMetadataWatcherReconciler(
		mgr.GetClient(),
		"widget-metadata-watcher",
		schema.GroupVersionKind{Group: "example.rustkube.io", Version: "v1", Kind: "Widget"},
	)
	if err := widgetMetaWatcher.SetupWithManager(mgr); err != nil {
		t.Fatalf("setup Widget MetadataWatcherReconciler: %v", err)
	}

	mgrCtx, mgrCancel := context.WithCancel(ctx)
	mgrDone := make(chan error, 1)
	go func() {
		mgrDone <- mgr.Start(mgrCtx)
	}()
	t.Cleanup(func() {
		mgrCancel()
		if err := <-mgrDone; err != nil {
			t.Errorf("primary manager exited with error: %v", err)
		}
	})

	waitForWebhookTCPReady(ctx, t, webhookHost, webhookPort)
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatalf("primary manager cache failed to sync")
	}

	// Direct uncached client for crisp, cache-independent assertions.
	directClient, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("create direct controller-runtime client: %v", err)
	}

	// Admission webhooks (both mutatingwebhookconfigurations and
	// validatingwebhookconfigurations in admissionregistration.k8s.io/v1) are
	// REQUIRED by the default release gate. Skipping them is permitted only
	// when RK_OPERATOR_ALLOW_PARTIAL_NO_ADMISSION=1 is explicitly set, which
	// marks the run as partial: true.
	admissionStatus := requireAdmissionWebhooks(t, cs.Discovery())
	recordGateResult(t, admissionStatus)
	if admissionStatus.Served {
		installAdmissionWebhooks(ctx, t, cs, directClient, testNS, webhookBaseURL, caBundle)
	} else {
		t.Logf("WARNING: partial gate run (partial: true; %s=%q): %s — "+
			"AdmissionDefaultingAndValidatingWebhooks will be skipped (not a full release-gate pass)",
			allowPartialNoAdmissionEnv, os.Getenv(allowPartialNoAdmissionEnv), admissionStatus.Reason)
	}

	t.Run("ShippedServerDiscovery", func(t *testing.T) {
		// The operator's API surface is reachable through the shipped binary.
		required := map[string][]string{
			"apiextensions.k8s.io/v1":      {"customresourcedefinitions", "customresourcedefinitions/status"},
			"coordination.k8s.io/v1":       {"leases"},
			"example.rustkube.io/v1":       {"widgets", "widgets/status", "widgets/scale", "widgetchildren", "widgetchildren/status"},
			"example.rustkube.io/v1alpha1": {"widgets", "widgets/status"},
		}
		if !admissionStatus.Partial {
			required[admissionRegistrationGV] = []string{mutatingWebhookResource, validatingWebhookResource}
		}
		for gv, want := range required {
			list, err := cs.Discovery().ServerResourcesForGroupVersion(gv)
			if err != nil {
				t.Fatalf("discovery %s: %v", gv, err)
			}
			have := map[string]bool{}
			for _, r := range list.APIResources {
				have[r.Name] = true
			}
			for _, r := range want {
				if !have[r] {
					t.Fatalf("shipped server does not serve %s %s (served: %v)", gv, r, have)
				}
			}
		}
	})

	t.Run("AdmissionDefaultingAndValidatingWebhooks", func(t *testing.T) {
		if admissionStatus.Partial {
			t.Skipf("partial: true (%s=1): %s", allowPartialNoAdmissionEnv, admissionStatus.Reason)
		}
		// 1. Defaulting webhook populates omitted spec.tier, spec.replicas, and annotation.
		w := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "defaulted-widget",
				Namespace: testNS,
			},
			Spec: widgetv1.WidgetSpec{
				Title: "hello-defaulting",
			},
		}
		if err := directClient.Create(ctx, w); err != nil {
			t.Fatalf("create defaulted-widget: %v", err)
		}
		if w.Spec.Tier != webhooks.DefaultTier {
			t.Fatalf("expected defaulted spec.tier=%q, got %q", webhooks.DefaultTier, w.Spec.Tier)
		}
		if w.Spec.Replicas == nil || *w.Spec.Replicas != 1 {
			t.Fatalf("expected defaulted spec.replicas=1, got %v", w.Spec.Replicas)
		}
		if got := w.Annotations[webhooks.DefaultedAnnotation]; got != "widget-webhook" {
			t.Fatalf("expected defaulting annotation %q=widget-webhook, got %q", webhooks.DefaultedAnnotation, got)
		}
		if wh.DefaultCalls.Load() == 0 {
			t.Fatalf("expected defaulting webhook calls > 0")
		}
		if wh.ValidateCalls.Load() == 0 {
			t.Fatalf("expected validating webhook calls > 0")
		}
		if tlsHandshakes.Load() == 0 {
			t.Fatalf("expected TLS connections from the shipped apiserver to the webhook server > 0")
		}

		// 2. Validating webhook rejects forbidden title with exact denial message.
		badTitle := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "forbidden-widget",
				Namespace: testNS,
			},
			Spec: widgetv1.WidgetSpec{
				Title: "forbidden",
			},
		}
		err := directClient.Create(ctx, badTitle)
		if err == nil {
			t.Fatalf("expected validating webhook to reject title=forbidden, but create succeeded")
		}
		if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) {
			t.Fatalf("expected 403 Forbidden or 422 Invalid from validating webhook, got: %v", err)
		}
		if !strings.Contains(err.Error(), forbiddenTitleDenialSubstring) {
			t.Fatalf("expected exact denial message, got: %v", err)
		}
		var check widgetv1.Widget
		if getErr := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "forbidden-widget"}, &check); !apierrors.IsNotFound(getErr) {
			t.Fatalf("rejected widget must not be persisted; get err=%v", getErr)
		}

		// 3. Validating webhook rejects out-of-range replicas.
		badReplicas := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "oversized-widget",
				Namespace: testNS,
			},
			Spec: widgetv1.WidgetSpec{
				Title:    "too-big",
				Replicas: int32Ptr(200),
			},
		}
		err = directClient.Create(ctx, badReplicas)
		if err == nil || !strings.Contains(err.Error(), "out of allowed range") {
			t.Fatalf("expected out-of-range validating webhook rejection, got: %v", err)
		}
	})

	t.Run("CRDMultiVersionConversionScaleAndTable", func(t *testing.T) {
		toBefore := widgetv1alpha1.ConvertToCount.Load()
		fromBefore := widgetv1alpha1.ConvertFromCount.Load()

		// 1. Create via v1alpha1 -> converted to v1 storage version by live HTTPS conversion webhook.
		alpha := &widgetv1alpha1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "converted-widget",
				Namespace: testNS,
			},
			Spec: widgetv1alpha1.WidgetSpec{
				DisplayName: "alpha-one",
				Size:        int32Ptr(3),
				Tier:        "gold",
				Message:     "born-in-v1alpha1",
			},
		}
		if err := directClient.Create(ctx, alpha); err != nil {
			t.Fatalf("create v1alpha1 Widget: %v", err)
		}
		if widgetv1alpha1.ConvertToCount.Load() <= toBefore {
			t.Fatalf("expected v1alpha1->v1 conversion webhook call on create")
		}
		if tlsHandshakes.Load() == 0 {
			t.Fatalf("expected caBundle-verified TLS connections from the shipped apiserver to the conversion webhook")
		}

		// 2. Read as v1 (storage version) and verify translated fields.
		var asV1 widgetv1.Widget
		key := types.NamespacedName{Namespace: testNS, Name: "converted-widget"}
		if err := directClient.Get(ctx, key, &asV1); err != nil {
			t.Fatalf("get Widget as v1: %v", err)
		}
		if asV1.Spec.Title != "alpha-one" || asV1.Spec.Replicas == nil || *asV1.Spec.Replicas != 3 || asV1.Spec.Tier != "gold" {
			t.Fatalf("unexpected v1 converted spec: %+v", asV1.Spec)
		}

		// Wait for reconciler to finish initial reconciliation before updating spec to avoid RV conflicts.
		waitForWidgetReady(ctx, t, directClient, key)

		// 3. Update via v1 -> read back via v1alpha1 -> live conversion webhook translates v1 -> v1alpha1.
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var cur widgetv1.Widget
			if err := directClient.Get(ctx, key, &cur); err != nil {
				return false, err
			}
			cur.Spec.Title = "beta-two"
			cur.Spec.Replicas = int32Ptr(5)
			if err := directClient.Update(ctx, &cur); err != nil {
				if apierrors.IsConflict(err) {
					return false, nil
				}
				return false, err
			}
			return true, nil
		}); err != nil {
			t.Fatalf("update Widget as v1: %v", err)
		}

		var backAlpha widgetv1alpha1.Widget
		if err := directClient.Get(ctx, key, &backAlpha); err != nil {
			t.Fatalf("get updated Widget back as v1alpha1: %v", err)
		}
		if backAlpha.Spec.DisplayName != "beta-two" || backAlpha.Spec.Size == nil || *backAlpha.Spec.Size != 5 || backAlpha.Spec.Tier != "gold" {
			t.Fatalf("unexpected v1alpha1 round-tripped spec: %+v", backAlpha.Spec)
		}
		if widgetv1alpha1.ConvertFromCount.Load() <= fromBefore {
			t.Fatalf("expected v1->v1alpha1 conversion webhook call on cross-version read")
		}

		// 4. Verify /scale subresource (GET + PUT, retrying on 409 Conflict against active reconciler).
		scaleClient, err := rest.HTTPClientFor(cfg)
		if err != nil {
			t.Fatalf("http client for scale: %v", err)
		}
		scaleURL := fmt.Sprintf("%s/apis/example.rustkube.io/v1/namespaces/%s/widgets/%s/scale", srv.URL, testNS, key.Name)
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			resp, err := scaleClient.Get(scaleURL)
			if err != nil {
				return false, err
			}
			rawScale, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return false, fmt.Errorf("GET /scale status=%d body=%s", resp.StatusCode, string(rawScale))
			}
			var scaleObj autoscalingv1.Scale
			if err := json.Unmarshal(rawScale, &scaleObj); err != nil {
				return false, fmt.Errorf("decode Scale: %w", err)
			}
			if scaleObj.Spec.Replicas != 5 {
				return false, fmt.Errorf("expected scale.spec.replicas=5, got %d", scaleObj.Spec.Replicas)
			}
			scaleObj.Spec.Replicas = 7
			putBody, _ := json.Marshal(&scaleObj)
			putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, scaleURL, strings.NewReader(string(putBody)))
			putReq.Header.Set("Content-Type", "application/json")
			putResp, err := scaleClient.Do(putReq)
			if err != nil {
				return false, err
			}
			putRespBody, _ := io.ReadAll(putResp.Body)
			_ = putResp.Body.Close()
			if putResp.StatusCode == http.StatusConflict {
				return false, nil
			}
			if putResp.StatusCode != http.StatusOK {
				return false, fmt.Errorf("PUT /scale status=%d body=%s", putResp.StatusCode, string(putRespBody))
			}
			return true, nil
		}); err != nil {
			t.Fatalf("scale GET/PUT failed: %v", err)
		}
		if err := directClient.Get(ctx, key, &asV1); err != nil {
			t.Fatalf("get Widget after /scale PUT: %v", err)
		}
		if asV1.Spec.Replicas == nil || *asV1.Spec.Replicas != 7 {
			t.Fatalf("expected spec.replicas=7 after /scale PUT, got %v", asV1.Spec.Replicas)
		}

		// 5. Verify CRD printer columns via Table negotiation.
		tableReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/apis/example.rustkube.io/v1/namespaces/%s/widgets", srv.URL, testNS), nil)
		tableReq.Header.Set("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io")
		tableResp, err := scaleClient.Do(tableReq)
		if err != nil {
			t.Fatalf("GET widgets as Table: %v", err)
		}
		tableRaw, _ := io.ReadAll(tableResp.Body)
		_ = tableResp.Body.Close()
		if tableResp.StatusCode != http.StatusOK {
			t.Fatalf("GET Table status=%d body=%s", tableResp.StatusCode, string(tableRaw))
		}
		var tbl metav1.Table
		if err := json.Unmarshal(tableRaw, &tbl); err != nil {
			t.Fatalf("decode Table: %v", err)
		}
		colNames := make([]string, 0, len(tbl.ColumnDefinitions))
		for _, cd := range tbl.ColumnDefinitions {
			colNames = append(colNames, cd.Name)
		}
		for _, wantCol := range []string{"Name", "Title", "Tier", "Replicas", "Phase", "Ready"} {
			found := false
			for _, got := range colNames {
				if got == wantCol {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected printer column %q in %v", wantCol, colNames)
			}
		}

		// 6. Verify OpenAPI structural schema rejects invalid field type (string for integer replicas).
		badJSON := `{"apiVersion":"example.rustkube.io/v1","kind":"Widget","metadata":{"name":"bad-schema","namespace":"` + testNS + `"},"spec":{"title":"ok","replicas":"not-an-int"}}`
		badReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/apis/example.rustkube.io/v1/namespaces/%s/widgets", srv.URL, testNS), strings.NewReader(badJSON))
		badReq.Header.Set("Content-Type", "application/json")
		badResp, err := scaleClient.Do(badReq)
		if err != nil {
			t.Fatalf("POST invalid schema widget: %v", err)
		}
		badBody, _ := io.ReadAll(badResp.Body)
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnprocessableEntity && badResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 422/400 for schema type violation, got %d: %s", badResp.StatusCode, string(badBody))
		}
	})

	t.Run("ConversionPreservesExplicitZeroReplicas", func(t *testing.T) {
		// replicas=0 is valid in v1; v1alpha1.size must be presence-aware so
		// v1 -> v1alpha1 -> v1 never re-defaults an explicit 0 to 1.
		key := types.NamespacedName{Namespace: testNS, Name: "zero-replicas-widget"}
		if err := directClient.Create(ctx, &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: testNS},
			Spec:       widgetv1.WidgetSpec{Title: "zero", Replicas: int32Ptr(0), Message: "v1-born"},
		}); err != nil {
			t.Fatalf("create v1 Widget with replicas=0: %v", err)
		}
		ready := waitForWidgetReady(ctx, t, directClient, key)
		if ready.Spec.Replicas == nil || *ready.Spec.Replicas != 0 {
			t.Fatalf("expected stored v1 replicas=0 (defaulting must not touch an explicit 0), got %v", ready.Spec.Replicas)
		}

		fromBefore := widgetv1alpha1.ConvertFromCount.Load()
		var alpha widgetv1alpha1.Widget
		if err := directClient.Get(ctx, key, &alpha); err != nil {
			t.Fatalf("get replicas=0 Widget as v1alpha1: %v", err)
		}
		if alpha.Spec.Size == nil || *alpha.Spec.Size != 0 {
			t.Fatalf("expected v1alpha1 *spec.size == 0, got %v", alpha.Spec.Size)
		}
		if widgetv1alpha1.ConvertFromCount.Load() <= fromBefore {
			t.Fatalf("expected live v1->v1alpha1 conversion webhook call")
		}

		// Update an unrelated field through v1alpha1 (retry on reconciler conflicts).
		toBefore := widgetv1alpha1.ConvertToCount.Load()
		var updated widgetv1alpha1.Widget
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var cur widgetv1alpha1.Widget
			if err := directClient.Get(ctx, key, &cur); err != nil {
				return false, err
			}
			cur.Spec.Message = "updated-via-v1alpha1"
			if err := directClient.Update(ctx, &cur); err != nil {
				if apierrors.IsConflict(err) {
					return false, nil
				}
				return false, err
			}
			updated = cur
			return true, nil
		}); err != nil {
			t.Fatalf("update replicas=0 Widget via v1alpha1: %v", err)
		}
		if widgetv1alpha1.ConvertToCount.Load() <= toBefore {
			t.Fatalf("expected live v1alpha1->v1 conversion webhook call on v1alpha1 update")
		}
		if updated.Spec.Message != "updated-via-v1alpha1" || updated.Spec.Size == nil || *updated.Spec.Size != 0 {
			t.Fatalf("expected v1alpha1 update response message=updated-via-v1alpha1 size=0, got message=%q size=%v", updated.Spec.Message, updated.Spec.Size)
		}

		var asV1 widgetv1.Widget
		if err := directClient.Get(ctx, key, &asV1); err != nil {
			t.Fatalf("get replicas=0 Widget back as v1: %v", err)
		}
		if asV1.Spec.Message != "updated-via-v1alpha1" {
			t.Fatalf("expected v1 spec.message=updated-via-v1alpha1, got %q", asV1.Spec.Message)
		}
		if asV1.Spec.Replicas == nil || *asV1.Spec.Replicas != 0 {
			t.Fatalf("v1 -> v1alpha1 -> v1 round-trip lost explicit replicas=0: got %v", asV1.Spec.Replicas)
		}
	})

	t.Run("ReconcilerFinalizerStatusAndSSA", func(t *testing.T) {
		key := types.NamespacedName{Namespace: testNS, Name: "reconciled-widget"}
		w := &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      key.Name,
				Namespace: testNS,
			},
			Spec: widgetv1.WidgetSpec{
				Title:    "reconcile-me",
				Replicas: int32Ptr(2),
				Message:  "initial",
			},
		}
		if err := directClient.Create(ctx, w); err != nil {
			t.Fatalf("create reconciled-widget: %v", err)
		}

		// Wait for reconciler to add finalizer, create owned ConfigMap + WidgetChild, and set status.ready=true.
		readyWidget := waitForWidgetReady(ctx, t, directClient, key)
		if !controllerutil.ContainsFinalizer(readyWidget, controllers.WidgetFinalizer) {
			t.Fatalf("expected finalizer %q on reconciled widget, got %v", controllers.WidgetFinalizer, readyWidget.Finalizers)
		}
		if readyWidget.Status.ObservedGeneration != readyWidget.Generation {
			t.Fatalf("expected observedGeneration=%d, got %d", readyWidget.Generation, readyWidget.Status.ObservedGeneration)
		}
		if readyWidget.Status.ChildCount != 2 || readyWidget.Status.Phase != "Active" {
			t.Fatalf("unexpected widget status: %+v", readyWidget.Status)
		}

		// Verify owned ConfigMap and WidgetChild have controller OwnerReferences pointing to Widget UID.
		var cm corev1.ConfigMap
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildConfigMapName(key.Name)}, &cm); err != nil {
			t.Fatalf("get owned ConfigMap: %v", err)
		}
		assertControllerOwnerRef(t, cm.OwnerReferences, readyWidget)

		var child widgetv1.WidgetChild
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildWidgetName(key.Name)}, &child); err != nil {
			t.Fatalf("get owned WidgetChild: %v", err)
		}
		assertControllerOwnerRef(t, child.OwnerReferences, readyWidget)

		// Verify Status().Patch updates /status without bumping metadata.generation.
		genBefore := readyWidget.Generation
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var cur widgetv1.Widget
			if err := directClient.Get(ctx, key, &cur); err != nil {
				return false, err
			}
			patched := cur.DeepCopy()
			patched.Status.Phase = "PatchedPhase"
			if err := directClient.Status().Patch(ctx, patched, client.MergeFrom(&cur)); err != nil {
				if apierrors.IsConflict(err) {
					return false, nil
				}
				return false, err
			}
			if patched.Status.Phase != "PatchedPhase" || patched.Generation != genBefore {
				return false, fmt.Errorf("unexpected result after Status().Patch: phase=%q gen=%d (want %d)", patched.Status.Phase, patched.Generation, genBefore)
			}
			return true, nil
		}); err != nil {
			t.Fatalf("Status().Patch failed: %v", err)
		}

		// Server-Side Apply (client.Apply) with two distinct field managers + conflict handling.
		ssaName := "ssa-widget"
		applyAlpha := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "example.rustkube.io/v1",
				"kind":       "Widget",
				"metadata": map[string]any{
					"name":      ssaName,
					"namespace": testNS,
					"labels": map[string]any{
						"app": "alpha",
					},
				},
				"spec": map[string]any{
					"title":   "ssa-title",
					"message": "from-alpha",
				},
			},
		}
		if err := directClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(applyAlpha), client.FieldOwner("operator-alpha")); err != nil {
			t.Fatalf("SSA apply by operator-alpha failed: %v", err)
		}

		// Disjoint field by operator-beta succeeds cleanly.
		applyBetaDisjoint := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "example.rustkube.io/v1",
				"kind":       "Widget",
				"metadata": map[string]any{
					"name":      ssaName,
					"namespace": testNS,
					"labels": map[string]any{
						"env": "staging",
					},
				},
			},
		}
		if err := directClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(applyBetaDisjoint), client.FieldOwner("operator-beta")); err != nil {
			t.Fatalf("SSA disjoint apply by operator-beta failed: %v", err)
		}
		var ssaGot widgetv1.Widget
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ssaName}, &ssaGot); err != nil {
			t.Fatalf("get SSA widget: %v", err)
		}
		if ssaGot.Labels["app"] != "alpha" || ssaGot.Labels["env"] != "staging" || ssaGot.Spec.Message != "from-alpha" {
			t.Fatalf("unexpected merged SSA object: labels=%v msg=%q", ssaGot.Labels, ssaGot.Spec.Message)
		}

		// Conflicting field owned by operator-alpha without ForceOwnership MUST return 409 Conflict.
		applyBetaConflict := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "example.rustkube.io/v1",
				"kind":       "Widget",
				"metadata": map[string]any{
					"name":      ssaName,
					"namespace": testNS,
				},
				"spec": map[string]any{
					"message": "from-beta",
				},
			},
		}
		conflictErr := directClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(applyBetaConflict), client.FieldOwner("operator-beta"))
		if !apierrors.IsConflict(conflictErr) {
			t.Fatalf("expected 409 Conflict on SSA field conflict without ForceOwnership, got: %v", conflictErr)
		}

		// Re-applying with ForceOwnership succeeds and transfers ownership.
		if err := directClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(applyBetaConflict), client.FieldOwner("operator-beta"), client.ForceOwnership); err != nil {
			t.Fatalf("SSA apply with ForceOwnership failed: %v", err)
		}
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: ssaName}, &ssaGot); err != nil {
			t.Fatalf("get SSA widget after ForceOwnership: %v", err)
		}
		if ssaGot.Spec.Message != "from-beta" {
			t.Fatalf("expected spec.message=from-beta after ForceOwnership, got %q", ssaGot.Spec.Message)
		}
	})

	t.Run("OwnerRefGarbageCollectionOfCRChildren", func(t *testing.T) {
		createAndWait := func(name string) types.NamespacedName {
			key := types.NamespacedName{Namespace: testNS, Name: name}
			w := &widgetv1.Widget{
				ObjectMeta: metav1.ObjectMeta{
					Name:      name,
					Namespace: testNS,
				},
				Spec: widgetv1.WidgetSpec{
					Title: "gc-" + name,
				},
			}
			if err := directClient.Create(ctx, w); err != nil {
				t.Fatalf("create %s: %v", name, err)
			}
			waitForWidgetReady(ctx, t, directClient, key)
			// Verify both children exist before deleting parent.
			var cm corev1.ConfigMap
			if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildConfigMapName(name)}, &cm); err != nil {
				t.Fatalf("owned ConfigMap for %s missing before delete: %v", name, err)
			}
			var child widgetv1.WidgetChild
			if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildWidgetName(name)}, &child); err != nil {
				t.Fatalf("owned WidgetChild for %s missing before delete: %v", name, err)
			}
			return key
		}

		// gcBarrier pins a blockOwnerDeletion=true WidgetChild after GC deletes it,
		// so the test controls exactly when the dependent may disappear and can
		// observe whether the owner waits for it (Foreground) or not (Background).
		const gcBarrier = "example.rustkube.io/gc-barrier"
		createPinnedChild := func(parentKey types.NamespacedName) (*widgetv1.Widget, types.NamespacedName) {
			var parent widgetv1.Widget
			if err := directClient.Get(ctx, parentKey, &parent); err != nil {
				t.Fatalf("get parent %s: %v", parentKey, err)
			}
			childKey := types.NamespacedName{Namespace: testNS, Name: parentKey.Name + "-pinned"}
			blocking := true
			pinned := &widgetv1.WidgetChild{
				ObjectMeta: metav1.ObjectMeta{
					Name:       childKey.Name,
					Namespace:  testNS,
					Finalizers: []string{gcBarrier},
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion:         widgetv1.GroupVersion.String(),
						Kind:               "Widget",
						Name:               parent.Name,
						UID:                parent.UID,
						BlockOwnerDeletion: &blocking,
					}},
				},
				Spec: widgetv1.WidgetChildSpec{ParentName: parent.Name, Payload: "gc-barrier"},
			}
			if err := directClient.Create(ctx, pinned); err != nil {
				t.Fatalf("create pinned child %s: %v", childKey, err)
			}
			return &parent, childKey
		}
		// waitChildTerminatingAndPinned waits until GC has issued the delete on the
		// pinned child (deletionTimestamp set) while gc-barrier still holds it.
		waitChildTerminatingAndPinned := func(childKey types.NamespacedName) {
			var child widgetv1.WidgetChild
			if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
				if err := directClient.Get(ctx, childKey, &child); err != nil {
					return false, err
				}
				return child.DeletionTimestamp != nil, nil
			}); err != nil {
				t.Fatalf("GC never marked pinned child %s for deletion (finalizers=%v): %v", childKey, child.Finalizers, err)
			}
			if !controllerutil.ContainsFinalizer(&child, gcBarrier) {
				t.Fatalf("pinned child %s lost %s before the test released it: %v", childKey, gcBarrier, child.Finalizers)
			}
		}
		releaseBarrier := func(childKey types.NamespacedName) {
			if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
				var cur widgetv1.WidgetChild
				if err := directClient.Get(ctx, childKey, &cur); err != nil {
					return false, err
				}
				orig := cur.DeepCopy()
				controllerutil.RemoveFinalizer(&cur, gcBarrier)
				if err := directClient.Patch(ctx, &cur, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{})); err != nil {
					if apierrors.IsConflict(err) {
						return false, nil
					}
					return false, err
				}
				return true, nil
			}); err != nil {
				t.Fatalf("remove %s from %s: %v", gcBarrier, childKey, err)
			}
		}

		// Case A: Foreground. The owner must stay present (terminating, holding the
		// foregroundDeletion finalizer) for as long as a blockOwnerDeletion
		// dependent exists; it may only disappear after the dependent is gone.
		fgKey := createAndWait("gc-fg")
		fgParent, fgPinned := createPinnedChild(fgKey)
		fgPolicy := metav1.DeletePropagationForeground
		if err := directClient.Delete(ctx, &widgetv1.Widget{ObjectMeta: metav1.ObjectMeta{Name: fgKey.Name, Namespace: fgKey.Namespace}}, &client.DeleteOptions{PropagationPolicy: &fgPolicy}); err != nil {
			t.Fatalf("delete gc-fg (Foreground): %v", err)
		}
		waitChildTerminatingAndPinned(fgPinned)
		// Non-pinned dependents are cascade-deleted while the owner still exists.
		waitForNotFound(ctx, t, directClient, types.NamespacedName{Namespace: testNS, Name: controllers.ChildConfigMapName(fgKey.Name)}, &corev1.ConfigMap{})
		waitForNotFound(ctx, t, directClient, types.NamespacedName{Namespace: testNS, Name: controllers.ChildWidgetName(fgKey.Name)}, &widgetv1.WidgetChild{})
		// Consistently: the owner stays present & terminating with foregroundDeletion
		// while the pinned child blocks it (a Background-like delete would 404 here).
		for deadline := time.Now().Add(1500 * time.Millisecond); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			var parent widgetv1.Widget
			if err := directClient.Get(ctx, fgKey, &parent); err != nil {
				t.Fatalf("Foreground owner %s disappeared while blockOwnerDeletion child %s is still present: %v", fgKey, fgPinned, err)
			}
			if parent.UID != fgParent.UID || parent.DeletionTimestamp == nil || !controllerutil.ContainsFinalizer(&parent, metav1.FinalizerDeleteDependents) {
				t.Fatalf("Foreground owner must be terminating with %q finalizer while child is pinned: uid=%s deletionTimestamp=%v finalizers=%v",
					metav1.FinalizerDeleteDependents, parent.UID, parent.DeletionTimestamp, parent.Finalizers)
			}
			var child widgetv1.WidgetChild
			if err := directClient.Get(ctx, fgPinned, &child); err != nil {
				t.Fatalf("pinned child %s vanished before release: %v", fgPinned, err)
			}
		}
		if reconciler.FinalizedCount(fgKey) < 1 {
			t.Fatalf("expected finalizer cleanup to run for %s", fgKey)
		}
		// Release the barrier: child goes first, then GC lets the owner go.
		releaseBarrier(fgPinned)
		waitForNotFound(ctx, t, directClient, fgPinned, &widgetv1.WidgetChild{})
		waitForNotFound(ctx, t, directClient, fgKey, &widgetv1.Widget{})

		// Case B: Background. The owner is deleted immediately even though the
		// same kind of pinned blockOwnerDeletion child still exists; GC deletes
		// the dependents afterwards.
		bgKey := createAndWait("gc-bg")
		_, bgPinned := createPinnedChild(bgKey)
		bgPolicy := metav1.DeletePropagationBackground
		if err := directClient.Delete(ctx, &widgetv1.Widget{ObjectMeta: metav1.ObjectMeta{Name: bgKey.Name, Namespace: bgKey.Namespace}}, &client.DeleteOptions{PropagationPolicy: &bgPolicy}); err != nil {
			t.Fatalf("delete gc-bg (Background): %v", err)
		}
		waitForNotFound(ctx, t, directClient, bgKey, &widgetv1.Widget{})
		if reconciler.FinalizedCount(bgKey) < 1 {
			t.Fatalf("expected finalizer cleanup to run for %s", bgKey)
		}
		var bgChild widgetv1.WidgetChild
		if err := directClient.Get(ctx, bgPinned, &bgChild); err != nil {
			t.Fatalf("Background owner is gone; pinned child %s must still be present: %v", bgPinned, err)
		}
		if !controllerutil.ContainsFinalizer(&bgChild, gcBarrier) {
			t.Fatalf("pinned child %s lost %s: %v", bgPinned, gcBarrier, bgChild.Finalizers)
		}
		waitChildTerminatingAndPinned(bgPinned)
		waitForNotFound(ctx, t, directClient, types.NamespacedName{Namespace: testNS, Name: controllers.ChildConfigMapName(bgKey.Name)}, &corev1.ConfigMap{})
		waitForNotFound(ctx, t, directClient, types.NamespacedName{Namespace: testNS, Name: controllers.ChildWidgetName(bgKey.Name)}, &widgetv1.WidgetChild{})
		releaseBarrier(bgPinned)
		waitForNotFound(ctx, t, directClient, bgPinned, &widgetv1.WidgetChild{})

		// Case C: Orphan propagation deletes parent while leaving BOTH ConfigMap AND WidgetChild intact
		// with their ownerReferences removed by GC.
		orphanKey := createAndWait("gc-orphan")
		orphanPolicy := metav1.DeletePropagationOrphan
		if err := directClient.Delete(ctx, &widgetv1.Widget{ObjectMeta: metav1.ObjectMeta{Name: orphanKey.Name, Namespace: orphanKey.Namespace}}, &client.DeleteOptions{PropagationPolicy: &orphanPolicy}); err != nil {
			t.Fatalf("delete gc-orphan (Orphan): %v", err)
		}
		waitForNotFound(ctx, t, directClient, orphanKey, &widgetv1.Widget{})
		// Give GC a short window to verify it does NOT delete orphaned children.
		time.Sleep(300 * time.Millisecond)

		var orphanCM corev1.ConfigMap
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildConfigMapName(orphanKey.Name)}, &orphanCM); err != nil {
			t.Fatalf("Orphan delete unexpectedly deleted owned ConfigMap: %v", err)
		}
		if len(orphanCM.OwnerReferences) != 0 {
			t.Fatalf("expected Orphan GC to strip ownerReferences from ConfigMap, got %+v", orphanCM.OwnerReferences)
		}
		var orphanChild widgetv1.WidgetChild
		if err := directClient.Get(ctx, types.NamespacedName{Namespace: testNS, Name: controllers.ChildWidgetName(orphanKey.Name)}, &orphanChild); err != nil {
			t.Fatalf("Orphan delete unexpectedly deleted owned WidgetChild CR: %v", err)
		}
		if len(orphanChild.OwnerReferences) != 0 {
			t.Fatalf("expected Orphan GC to strip ownerReferences from WidgetChild, got %+v", orphanChild.OwnerReferences)
		}
	})

	t.Run("DynamicClientAndRESTMapper", func(t *testing.T) {
		disc, err := discovery.NewDiscoveryClientForConfig(cfg)
		if err != nil {
			t.Fatalf("create discovery client: %v", err)
		}

		// 1. Verify restmapper.GetAPIGroupResources + NewDiscoveryRESTMapper.
		groupResources, err := restmapper.GetAPIGroupResources(disc)
		if err != nil {
			t.Fatalf("GetAPIGroupResources: %v", err)
		}
		staticMapper := restmapper.NewDiscoveryRESTMapper(groupResources)
		gvk := schema.GroupVersionKind{Group: "example.rustkube.io", Version: "v1", Kind: "Widget"}
		mapping, err := staticMapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		if err != nil {
			t.Fatalf("DiscoveryRESTMapper.RESTMapping(%v): %v", gvk, err)
		}
		if mapping.Resource != (schema.GroupVersionResource{Group: "example.rustkube.io", Version: "v1", Resource: "widgets"}) {
			t.Fatalf("unexpected static RESTMapping resource: %+v", mapping.Resource)
		}

		// 2. Verify DeferredDiscoveryRESTMapper with MemCacheClient.
		deferredMapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(disc))
		defMapping, err := deferredMapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		if err != nil {
			t.Fatalf("DeferredDiscoveryRESTMapper.RESTMapping(%v): %v", gvk, err)
		}
		if defMapping.Resource != mapping.Resource {
			t.Fatalf("deferred mapper mismatch: got %v want %v", defMapping.Resource, mapping.Resource)
		}

		// 3. Exercise dynamic.NewForConfig CRUD + Watch + UpdateStatus.
		dynClient, err := dynamic.NewForConfig(cfg)
		if err != nil {
			t.Fatalf("build dynamic client: %v", err)
		}
		res := dynClient.Resource(defMapping.Resource).Namespace(testNS)

		// Open watch before create so we observe ADDED, MODIFIED, and DELETED live.
		listBefore, err := res.List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("dynamic List: %v", err)
		}
		watcher, err := res.Watch(ctx, metav1.ListOptions{
			ResourceVersion: listBefore.GetResourceVersion(),
			FieldSelector:   "metadata.name=dyn-widget",
		})
		if err != nil {
			t.Fatalf("dynamic Watch: %v", err)
		}
		defer watcher.Stop()

		created, err := res.Create(ctx, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "example.rustkube.io/v1",
				"kind":       "Widget",
				"metadata": map[string]any{
					"name":      "dyn-widget",
					"namespace": testNS,
				},
				"spec": map[string]any{
					"title": "dynamic-title",
				},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("dynamic Create: %v", err)
		}

		waitForWatchEvent(ctx, t, watcher.ResultChan(), watch.Added, "dyn-widget")

		// Dynamic Get + UpdateStatus (retrying on 409 Conflict against active reconciler).
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			got, err := res.Get(ctx, "dyn-widget", metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			if err := unstructured.SetNestedField(got.Object, "DynamicStatus", "status", "phase"); err != nil {
				return false, err
			}
			updatedStatus, err := res.UpdateStatus(ctx, got, metav1.UpdateOptions{})
			if err != nil {
				if apierrors.IsConflict(err) {
					return false, nil
				}
				return false, err
			}
			phase, _, _ := unstructured.NestedString(updatedStatus.Object, "status", "phase")
			if phase != "DynamicStatus" {
				return false, fmt.Errorf("expected status.phase=DynamicStatus, got %q", phase)
			}
			return true, nil
		}); err != nil {
			t.Fatalf("dynamic UpdateStatus failed: %v", err)
		}
		waitForWatchEvent(ctx, t, watcher.ResultChan(), watch.Modified, "dyn-widget")

		// Dynamic Delete (reconciler removes finalizer, then DELETED event arrives).
		_ = created
		if err := res.Delete(ctx, "dyn-widget", metav1.DeleteOptions{}); err != nil {
			t.Fatalf("dynamic Delete: %v", err)
		}
		waitForWatchEvent(ctx, t, watcher.ResultChan(), watch.Deleted, "dyn-widget")
	})

	t.Run("MetadataOnlyInformers", func(t *testing.T) {
		// Part A: Direct k8s.io/client-go/metadata informers over BOTH built-in ConfigMap and CR Widget.
		metaClient, err := metadata.NewForConfig(cfg)
		if err != nil {
			t.Fatalf("metadata.NewForConfig: %v", err)
		}
		factory := metadatainformer.NewFilteredSharedInformerFactory(metaClient, 0, testNS, nil)

		cmGVR := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "configmaps"}
		widgetGVR := schema.GroupVersionResource{Group: "example.rustkube.io", Version: "v1", Resource: "widgets"}

		cmInformer := factory.ForResource(cmGVR).Informer()
		widgetInformer := factory.ForResource(widgetGVR).Informer()

		var eventsMu sync.Mutex
		cmEvents := make(map[string][]string)
		widgetEvents := make(map[string][]string)
		recordEvent := func(m map[string][]string, kind string, obj any) {
			if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = d.Obj
			}
			pm, ok := obj.(*metav1.PartialObjectMetadata)
			if !ok {
				return
			}
			eventsMu.Lock()
			m[pm.Name] = append(m[pm.Name], kind+":"+pm.Labels["meta-phase"])
			eventsMu.Unlock()
		}

		if _, err := cmInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(obj any) { recordEvent(cmEvents, "add", obj) },
			UpdateFunc: func(_, obj any) { recordEvent(cmEvents, "update", obj) },
			DeleteFunc: func(obj any) { recordEvent(cmEvents, "delete", obj) },
		}); err != nil {
			t.Fatalf("add ConfigMap metadata handler: %v", err)
		}
		if _, err := widgetInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc:    func(obj any) { recordEvent(widgetEvents, "add", obj) },
			UpdateFunc: func(_, obj any) { recordEvent(widgetEvents, "update", obj) },
			DeleteFunc: func(obj any) { recordEvent(widgetEvents, "delete", obj) },
		}); err != nil {
			t.Fatalf("add Widget metadata handler: %v", err)
		}

		stopCh := make(chan struct{})
		defer close(stopCh)
		factory.Start(stopCh)
		synced := factory.WaitForCacheSync(stopCh)
		if !synced[cmGVR] || !synced[widgetGVR] {
			t.Fatalf("metadata informers failed to sync: %+v", synced)
		}

		// Drive live Create -> Update -> Delete for ConfigMap (built-in) and Widget (CR).
		cmObj, err := cs.CoreV1().ConfigMaps(testNS).Create(ctx, &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "meta-cm",
				Namespace: testNS,
				Labels:    map[string]string{"meta-phase": "v1"},
			},
			Data: map[string]string{"k": "v"},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create meta-cm: %v", err)
		}
		cmObj.Labels["meta-phase"] = "v2"
		if _, err := cs.CoreV1().ConfigMaps(testNS).Update(ctx, cmObj, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("update meta-cm: %v", err)
		}
		if err := cs.CoreV1().ConfigMaps(testNS).Delete(ctx, "meta-cm", metav1.DeleteOptions{}); err != nil {
			t.Fatalf("delete meta-cm: %v", err)
		}

		metaWidgetKey := types.NamespacedName{Namespace: testNS, Name: "meta-widget"}
		if err := directClient.Create(ctx, &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{
				Name:      metaWidgetKey.Name,
				Namespace: testNS,
				Labels:    map[string]string{"meta-phase": "v1"},
			},
			Spec: widgetv1.WidgetSpec{Title: "metadata-cr"},
		}); err != nil {
			t.Fatalf("create meta-widget: %v", err)
		}
		waitForWidgetReady(ctx, t, directClient, metaWidgetKey)
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			var cur widgetv1.Widget
			if err := directClient.Get(ctx, metaWidgetKey, &cur); err != nil {
				return false, err
			}
			if cur.Labels == nil {
				cur.Labels = make(map[string]string)
			}
			cur.Labels["meta-phase"] = "v2"
			if err := directClient.Update(ctx, &cur); err != nil {
				if apierrors.IsConflict(err) {
					return false, nil
				}
				return false, err
			}
			return true, nil
		}); err != nil {
			t.Fatalf("update meta-widget: %v", err)
		}
		if err := directClient.Delete(ctx, &widgetv1.Widget{ObjectMeta: metav1.ObjectMeta{Name: metaWidgetKey.Name, Namespace: testNS}}); err != nil {
			t.Fatalf("delete meta-widget: %v", err)
		}

		hasEventPrefix := func(m map[string][]string, name, want string) bool {
			eventsMu.Lock()
			defer eventsMu.Unlock()
			for _, ev := range m[name] {
				if ev == want {
					return true
				}
			}
			return false
		}
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
			cmOK := hasEventPrefix(cmEvents, "meta-cm", "add:v1") &&
				hasEventPrefix(cmEvents, "meta-cm", "update:v2") &&
				hasEventPrefix(cmEvents, "meta-cm", "delete:v2")
			wOK := hasEventPrefix(widgetEvents, "meta-widget", "add:v1") &&
				hasEventPrefix(widgetEvents, "meta-widget", "update:v2") &&
				hasEventPrefix(widgetEvents, "meta-widget", "delete:v2")
			return cmOK && wOK, nil
		}); err != nil {
			eventsMu.Lock()
			t.Fatalf("client-go metadata informers missed live events: cm=%v widget=%v err=%v", cmEvents["meta-cm"], widgetEvents["meta-widget"], err)
		}

		// Part B: controller-runtime `builder.OnlyMetadata` watchers over built-in Secret and CR Widget.
		secKey := types.NamespacedName{Namespace: testNS, Name: "meta-only-secret"}
		if _, err := cs.CoreV1().Secrets(testNS).Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      secKey.Name,
				Namespace: testNS,
				Labels:    map[string]string{"watched": "metadata-only"},
			},
			StringData: map[string]string{"token": "top-secret"},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create meta-only-secret: %v", err)
		}
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
			obs, ok := secretMetaWatcher.Observed(secKey)
			return ok && obs.Labels["watched"] == "metadata-only" && obs.UID != "", nil
		}); err != nil {
			t.Fatalf("controller-runtime OnlyMetadata Secret watcher did not observe secret: %v", err)
		}
		if err := cs.CoreV1().Secrets(testNS).Delete(ctx, secKey.Name, metav1.DeleteOptions{}); err != nil {
			t.Fatalf("delete meta-only-secret: %v", err)
		}
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
			return secretMetaWatcher.WasDeleted(secKey), nil
		}); err != nil {
			t.Fatalf("controller-runtime OnlyMetadata Secret watcher did not observe deletion: %v", err)
		}

		// Verify controller-runtime OnlyMetadata Widget watcher observed meta-widget deletion too.
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
			return widgetMetaWatcher.WasDeleted(metaWidgetKey), nil
		}); err != nil {
			t.Fatalf("controller-runtime OnlyMetadata Widget watcher did not observe meta-widget deletion: %v", err)
		}

		// Exercise direct client-go/metadata List (PartialObjectMetadataList) for both built-ins and CRs.
		if _, err := metaClient.Resource(cmGVR).Namespace(testNS).List(ctx, metav1.ListOptions{}); err != nil {
			t.Fatalf("metadata client List ConfigMaps: %v", err)
		}
		if _, err := metaClient.Resource(widgetGVR).Namespace(testNS).List(ctx, metav1.ListOptions{}); err != nil {
			t.Fatalf("metadata client List Widgets: %v", err)
		}

		// Part C: Wire-level verification that PartialObjectMetadataList / PartialObjectMetadata
		// negotiation actually occurred for both built-ins and CRs (covering both KEP-3157
		// WatchList informers and direct PartialObjectMetadataList requests).
		observedReqs := srv.ObservedRequests()
		var sawBuiltinPartialList, sawBuiltinPartialWatch, sawCRPartialList, sawCRPartialWatch bool
		for _, r := range observedReqs {
			if r.Status != http.StatusOK {
				continue
			}
			if strings.Contains(r.Target, "/api/v1/namespaces/"+testNS+"/configmaps") {
				if strings.Contains(r.Accept, "as=PartialObjectMetadataList") {
					sawBuiltinPartialList = true
				}
				if strings.Contains(r.Target, "watch=true") && strings.Contains(r.Accept, "as=PartialObjectMetadata") {
					sawBuiltinPartialWatch = true
				}
			}
			if strings.Contains(r.Target, "/apis/example.rustkube.io/v1/namespaces/"+testNS+"/widgets") {
				if strings.Contains(r.Accept, "as=PartialObjectMetadataList") {
					sawCRPartialList = true
				}
				if strings.Contains(r.Target, "watch=true") && strings.Contains(r.Accept, "as=PartialObjectMetadata") {
					sawCRPartialWatch = true
				}
			}
		}
		if !sawBuiltinPartialList || !sawBuiltinPartialWatch || !sawCRPartialList || !sawCRPartialWatch {
			t.Fatalf("expected wire-level PartialObjectMetadata[List] requests (builtinList=%v builtinWatch=%v crList=%v crWatch=%v)",
				sawBuiltinPartialList, sawBuiltinPartialWatch, sawCRPartialList, sawCRPartialWatch)
		}

		// Part D: raw wire proofs that PartialObjectMetadata[List] responses carry
		// ONLY apiVersion/kind/metadata, for a built-in (Secret with .data) and a CR
		// (Widget with .spec and a reconciled .status), over JSON watch, JSON list
		// and protobuf list. Unique marker values live only in the stripped
		// payload fields, so their absence from the raw bytes proves stripping.
		httpClient, err := rest.HTTPClientFor(cfg)
		if err != nil {
			t.Fatalf("http client for partial check: %v", err)
		}
		const (
			secretMarker = "pom-secret-data-marker-7f3a"
			specMarker   = "pom-widget-spec-marker-91c2"
			statusMarker = "reconciled by primary-operator"
		)
		secretsURL := fmt.Sprintf("%s/api/v1/namespaces/%s/secrets", srv.URL, testNS)
		widgetsURL := fmt.Sprintf("%s/apis/example.rustkube.io/v1/namespaces/%s/widgets", srv.URL, testNS)

		secretListBefore, err := cs.CoreV1().Secrets(testNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list secrets before fixtures: %v", err)
		}
		var widgetListBefore widgetv1.WidgetList
		if err := directClient.List(ctx, &widgetListBefore, client.InNamespace(testNS)); err != nil {
			t.Fatalf("list widgets before fixtures: %v", err)
		}

		pomSecret, err := cs.CoreV1().Secrets(testNS).Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "pom-secret", Namespace: testNS},
			Data:       map[string][]byte{"token": []byte(secretMarker)},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("create pom-secret: %v", err)
		}
		pomWidgetKey := types.NamespacedName{Namespace: testNS, Name: "pom-widget"}
		if err := directClient.Create(ctx, &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: pomWidgetKey.Name, Namespace: testNS},
			Spec:       widgetv1.WidgetSpec{Title: specMarker, Message: specMarker},
		}); err != nil {
			t.Fatalf("create pom-widget: %v", err)
		}
		pomWidget := waitForWidgetReady(ctx, t, directClient, pomWidgetKey)
		// Sanity: the full (non-partial) objects really carry the markers.
		if string(pomSecret.Data["token"]) != secretMarker {
			t.Fatalf("pom-secret full object lacks data marker: %v", pomSecret.Data)
		}
		if c := meta.FindStatusCondition(pomWidget.Status.Conditions, "Ready"); c == nil || c.Message != statusMarker || pomWidget.Spec.Title != specMarker {
			t.Fatalf("pom-widget full object lacks spec/status markers: spec=%+v status=%+v", pomWidget.Spec, pomWidget.Status)
		}

		// D.1: raw JSON watch with Accept: as=PartialObjectMetadata.
		if n := readPartialWatchUntil(ctx, t, httpClient, secretsURL, secretListBefore.ResourceVersion,
			pomSecret.Name, testNS, pomSecret.UID, pomSecret.ResourceVersion, secretMarker, b64(secretMarker)); n < 1 {
			t.Fatalf("raw PartialObjectMetadata watch saw no pom-secret events")
		}
		if n := readPartialWatchUntil(ctx, t, httpClient, widgetsURL, widgetListBefore.ResourceVersion,
			pomWidget.Name, testNS, pomWidget.UID, pomWidget.ResourceVersion, specMarker, statusMarker); n < 2 {
			// ADDED + (finalizer/status) MODIFIED events at minimum.
			t.Fatalf("raw PartialObjectMetadata watch saw %d pom-widget events, want >= 2", n)
		}

		// D.2: JSON PartialObjectMetadataList for built-in and CR.
		assertJSONPartialList(ctx, t, httpClient, secretsURL, pomSecret.Name, testNS, pomSecret.UID, secretMarker, b64(secretMarker))
		assertJSONPartialList(ctx, t, httpClient, widgetsURL, pomWidget.Name, testNS, pomWidget.UID, specMarker, statusMarker)

		// D.3: protobuf PartialObjectMetadataList (k8s\x00 + runtime.Unknown envelope),
		// decoded with the apimachinery protobuf serializer. Built-ins MUST serve it.
		assertProtobufPartialList(ctx, t, httpClient, secretsURL, pomSecret.Name, testNS, pomSecret.UID, secretMarker)
		// CRs: negotiate exactly like client-go's metadata client (protobuf
		// preferred, JSON fallback) and strictly decode whichever arrives.
		// KNOWN rk-apiserver GAP: the CR handler currently answers a
		// protobuf-only PartialObjectMetadataList request with 406 (upstream
		// kube-apiserver serves it); the negotiated request below must still
		// succeed and strip spec/status.
		if ct := assertNegotiatedPartialList(ctx, t, httpClient, widgetsURL, pomWidget.Name, testNS, pomWidget.UID, specMarker, statusMarker); !strings.HasPrefix(ct, "application/vnd.kubernetes.protobuf") {
			t.Logf("rk-apiserver gap: CR PartialObjectMetadataList negotiated %q instead of protobuf", ct)
		}
	})

	t.Run("LeaderElectionFailover", func(t *testing.T) {
		// Dedicated namespace scoped to the two leader-elected Widget operator managers.
		const leNS = "operator-leader-election"
		ensureNamespace(ctx, t, cs, leNS)

		const leaseName = "widget-operator-leader"
		leaseDur := 3 * time.Second
		renewDeadline := 2 * time.Second
		retryPeriod := 300 * time.Millisecond

		startLeaderMgr := func(id string) (ctrl.Manager, context.CancelFunc, chan error) {
			m := newTestManager(t, cfg, scheme, ctrl.Options{
				LeaderElection:                true,
				LeaderElectionID:              leaseName,
				LeaderElectionNamespace:       leNS,
				LeaderElectionReleaseOnCancel: true,
				LeaseDuration:                 &leaseDur,
				RenewDeadline:                 &renewDeadline,
				RetryPeriod:                   &retryPeriod,
				Cache: ctrlcache.Options{
					DefaultNamespaces: map[string]ctrlcache.Config{
						leNS: {},
					},
				},
			})
			rec := controllers.NewWidgetReconciler(m.GetClient(), m.GetScheme(), id)
			if err := rec.SetupWithManager(m); err != nil {
				t.Fatalf("setup WidgetReconciler for %s: %v", id, err)
			}
			mCtx, mCancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() {
				done <- m.Start(mCtx)
			}()
			return m, mCancel, done
		}

		mgr1, cancel1, done1 := startLeaderMgr("leader-1")
		mgr1Stopped := false
		defer func() {
			if !mgr1Stopped {
				cancel1()
				<-done1
			}
		}()

		// 1. Wait for Manager 1 to win leadership and create the Lease.
		select {
		case <-mgr1.Elected():
		case <-time.After(15 * time.Second):
			t.Fatalf("manager 1 did not acquire leadership within timeout")
		}

		lease1, err := cs.CoordinationV1().Leases(leNS).Get(ctx, leaseName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get leader election Lease: %v", err)
		}
		if lease1.Spec.HolderIdentity == nil || *lease1.Spec.HolderIdentity == "" {
			t.Fatalf("expected non-empty Lease holderIdentity, got %+v", lease1.Spec)
		}
		holder1 := *lease1.Spec.HolderIdentity

		// Verify leader 1 reconciles a real Widget in leNS.
		w1Key := types.NamespacedName{Namespace: leNS, Name: "leader-widget-1"}
		if err := directClient.Create(ctx, &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: w1Key.Name, Namespace: leNS},
			Spec:       widgetv1.WidgetSpec{Title: "by-leader-1"},
		}); err != nil {
			t.Fatalf("create leader-widget-1: %v", err)
		}
		waitForWidgetReady(ctx, t, directClient, w1Key)
		waitForConfigMapLabel(ctx, t, cs, leNS, controllers.ChildConfigMapName(w1Key.Name), "example.rustkube.io/operator", "leader-1")

		// 2. Start Manager 2 in standby and confirm it does NOT steal leadership while Manager 1 runs.
		mgr2, cancel2, done2 := startLeaderMgr("leader-2")
		defer func() {
			cancel2()
			if err := <-done2; err != nil {
				t.Errorf("manager 2 exited with error: %v", err)
			}
		}()

		select {
		case <-mgr2.Elected():
			t.Fatalf("manager 2 acquired leadership while manager 1 was still active")
		case <-time.After(1 * time.Second):
			// Expected: standby while manager 1 holds the Lease.
		}

		// 3. Stop Manager 1 -> Manager 2 acquires Lease and reconciles a brand-new Widget!
		cancel1()
		err1 := <-done1
		// Mark stopped BEFORE any Fatalf so the deferred cleanup never blocks
		// on a second receive from done1.
		mgr1Stopped = true
		if err1 != nil {
			t.Fatalf("manager 1 exited with error on cancel: %v", err1)
		}

		select {
		case <-mgr2.Elected():
		case <-time.After(15 * time.Second):
			t.Fatalf("manager 2 did not acquire leadership after manager 1 stopped")
		}

		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			l, err := cs.CoordinationV1().Leases(leNS).Get(ctx, leaseName, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			return l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "" && *l.Spec.HolderIdentity != holder1, nil
		}); err != nil {
			t.Fatalf("Lease holderIdentity did not fail over from %q: %v", holder1, err)
		}

		w2Key := types.NamespacedName{Namespace: leNS, Name: "leader-widget-2"}
		if err := directClient.Create(ctx, &widgetv1.Widget{
			ObjectMeta: metav1.ObjectMeta{Name: w2Key.Name, Namespace: leNS},
			Spec:       widgetv1.WidgetSpec{Title: "by-leader-2"},
		}); err != nil {
			t.Fatalf("create leader-widget-2: %v", err)
		}
		waitForWidgetReady(ctx, t, directClient, w2Key)
		waitForConfigMapLabel(ctx, t, cs, leNS, controllers.ChildConfigMapName(w2Key.Name), "example.rustkube.io/operator", "leader-2")
	})
}

func waitForWidgetReady(ctx context.Context, t *testing.T, c client.Client, key types.NamespacedName) *widgetv1.Widget {
	t.Helper()
	var got widgetv1.Widget
	if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		if err := c.Get(ctx, key, &got); err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}
		return got.Status.Ready && got.Status.ObservedGeneration == got.Generation &&
			controllerutil.ContainsFinalizer(&got, controllers.WidgetFinalizer), nil
	}); err != nil {
		t.Fatalf("widget %s did not become Ready (last status=%+v finalizers=%v): %v", key, got.Status, got.Finalizers, err)
	}
	return &got
}

func waitForNotFound(ctx context.Context, t *testing.T, c client.Client, key types.NamespacedName, obj client.Object) {
	t.Helper()
	if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		err := c.Get(ctx, key, obj)
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}); err != nil {
		t.Fatalf("object %T %s was not deleted within timeout: %v", obj, key, err)
	}
}

func assertControllerOwnerRef(t *testing.T, refs []metav1.OwnerReference, owner *widgetv1.Widget) {
	t.Helper()
	for _, ref := range refs {
		if ref.UID == owner.UID && ref.Kind == "Widget" && ref.Name == owner.Name && ref.Controller != nil && *ref.Controller {
			return
		}
	}
	t.Fatalf("expected controller ownerReference to Widget %s (uid=%s), got %+v", owner.Name, owner.UID, refs)
}

func waitForWatchEvent(ctx context.Context, t *testing.T, ch <-chan watch.Event, wantType watch.EventType, wantName string) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("context canceled waiting for watch %s on %s", wantType, wantName)
		case <-deadline.C:
			t.Fatalf("timed out waiting for watch %s on %s", wantType, wantName)
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("watch channel closed waiting for %s on %s", wantType, wantName)
			}
			if ev.Type != wantType {
				continue
			}
			if u, ok := ev.Object.(*unstructured.Unstructured); ok && u.GetName() == wantName {
				return
			}
		}
	}
}

func waitForConfigMapLabel(ctx context.Context, t *testing.T, cs *kubernetes.Clientset, ns, name, k, want string) {
	t.Helper()
	if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			return false, err
		}
		return cm.Labels[k] == want, nil
	}); err != nil {
		t.Fatalf("ConfigMap %s/%s label %s did not reach %q: %v", ns, name, k, want, err)
	}
}

// partialJSONAccept requests JSON PartialObjectMetadata (single objects / watch events).
const partialJSONAccept = "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io"

// assertPartialObjectEnvelope asserts a decoded JSON object is a bare
// meta.k8s.io/v1 PartialObjectMetadata: only apiVersion/kind/metadata keys
// (no data/spec/status/type/...), and, when wantName is set, the exact identity.
func assertPartialObjectEnvelope(t *testing.T, obj map[string]any, requireTypeMeta bool, wantName, wantNS string, wantUID types.UID) {
	t.Helper()
	for k := range obj {
		switch k {
		case "apiVersion", "kind", "metadata":
		default:
			t.Fatalf("PartialObjectMetadata must only carry apiVersion/kind/metadata, found %q in %v", k, obj)
		}
	}
	for _, forbidden := range []string{"data", "stringData", "spec", "status"} {
		if _, ok := obj[forbidden]; ok {
			t.Fatalf("PartialObjectMetadata leaked %q: %v", forbidden, obj)
		}
	}
	if requireTypeMeta && (obj["apiVersion"] != "meta.k8s.io/v1" || obj["kind"] != "PartialObjectMetadata") {
		t.Fatalf("expected apiVersion=meta.k8s.io/v1 kind=PartialObjectMetadata, got apiVersion=%v kind=%v", obj["apiVersion"], obj["kind"])
	}
	if wantName == "" {
		return
	}
	md, _ := obj["metadata"].(map[string]any)
	if md["name"] != wantName || md["namespace"] != wantNS || md["uid"] != string(wantUID) {
		t.Fatalf("expected metadata name=%s namespace=%s uid=%s, got name=%v namespace=%v uid=%v",
			wantName, wantNS, wantUID, md["name"], md["namespace"], md["uid"])
	}
}

func assertNoMarkers(t *testing.T, what string, raw []byte, markers ...string) {
	t.Helper()
	for _, m := range markers {
		if bytes.Contains(raw, []byte(m)) {
			t.Fatalf("%s leaked stripped payload marker %q", what, m)
		}
	}
}

// readPartialWatchUntil opens a raw HTTP watch (`Accept: as=PartialObjectMetadata`)
// from fromRV, decodes every raw JSON watch event object into map[string]any, and
// asserts each is a bare PartialObjectMetadata. It returns the number of events
// seen for wantName once the event carrying untilRV arrives.
func readPartialWatchUntil(ctx context.Context, t *testing.T, hc *http.Client, url, fromRV, wantName, wantNS string, wantUID types.UID, untilRV string, markers ...string) int {
	t.Helper()
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url+"?watch=true&resourceVersion="+fromRV, nil)
	if err != nil {
		t.Fatalf("build watch request: %v", err)
	}
	req.Header.Set("Accept", partialJSONAccept)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("raw PartialObjectMetadata watch %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("raw PartialObjectMetadata watch %s status=%d body=%s", url, resp.StatusCode, string(b))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("raw PartialObjectMetadata watch %s: expected JSON Content-Type, got %q", url, ct)
	}
	dec := json.NewDecoder(resp.Body)
	seen := 0
	for {
		var ev struct {
			Type   string          `json:"type"`
			Object json.RawMessage `json:"object"`
		}
		if err := dec.Decode(&ev); err != nil {
			t.Fatalf("raw watch %s ended before event rv=%s for %s (saw %d): %v", url, untilRV, wantName, seen, err)
		}
		switch ev.Type {
		case "ADDED", "MODIFIED", "DELETED":
		case "BOOKMARK":
			continue
		default:
			t.Fatalf("raw watch %s unexpected event type %q: %s", url, ev.Type, string(ev.Object))
		}
		var obj map[string]any
		if err := json.Unmarshal(ev.Object, &obj); err != nil {
			t.Fatalf("decode raw watch event object: %v (%s)", err, string(ev.Object))
		}
		assertPartialObjectEnvelope(t, obj, true, "", "", "")
		md, _ := obj["metadata"].(map[string]any)
		if md["name"] != wantName {
			continue
		}
		assertPartialObjectEnvelope(t, obj, true, wantName, wantNS, wantUID)
		assertNoMarkers(t, "raw PartialObjectMetadata watch event for "+wantName, ev.Object, markers...)
		seen++
		if md["resourceVersion"] == untilRV {
			return seen
		}
	}
}

func getRaw(ctx context.Context, t *testing.T, hc *http.Client, url, accept string) ([]byte, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", url, err)
	}
	req.Header.Set("Accept", accept)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET %s (%s): %v", url, accept, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s (%s) status=%d body=%s", url, accept, resp.StatusCode, string(raw))
	}
	return raw, resp.Header.Get("Content-Type")
}

// assertJSONPartialList asserts a JSON PartialObjectMetadataList contains the
// expected item with only metadata.
func assertJSONPartialList(ctx context.Context, t *testing.T, hc *http.Client, url, wantName, wantNS string, wantUID types.UID, markers ...string) {
	t.Helper()
	raw, _ := getRaw(ctx, t, hc, url, "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io")
	decodeJSONPartialList(t, url, raw, wantName, wantNS, wantUID, markers...)
}

func decodeJSONPartialList(t *testing.T, url string, raw []byte, wantName, wantNS string, wantUID types.UID, markers ...string) {
	t.Helper()
	var list map[string]any
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("decode JSON PartialObjectMetadataList %s: %v", url, err)
	}
	if list["kind"] != "PartialObjectMetadataList" || list["apiVersion"] != "meta.k8s.io/v1" {
		t.Fatalf("unexpected JSON partial list envelope from %s: kind=%v apiVersion=%v", url, list["kind"], list["apiVersion"])
	}
	items, _ := list["items"].([]any)
	found := false
	for _, it := range items {
		obj, ok := it.(map[string]any)
		if !ok {
			t.Fatalf("PartialObjectMetadataList item is not an object: %v", it)
		}
		assertPartialObjectEnvelope(t, obj, false, "", "", "")
		if md, _ := obj["metadata"].(map[string]any); md["name"] == wantName {
			assertPartialObjectEnvelope(t, obj, false, wantName, wantNS, wantUID)
			found = true
		}
	}
	if !found {
		t.Fatalf("JSON PartialObjectMetadataList %s missing item %s (%d items)", url, wantName, len(items))
	}
	assertNoMarkers(t, "JSON PartialObjectMetadataList "+url, raw, markers...)
}

// assertProtobufPartialList decodes a `k8s\x00` protobuf PartialObjectMetadataList
// envelope (runtime.Unknown -> metav1.PartialObjectMetadataList), asserting the
// exact TypeMeta and the expected item, with no payload bytes from data/spec/status.
func assertProtobufPartialList(ctx context.Context, t *testing.T, hc *http.Client, url, wantName, wantNS string, wantUID types.UID, markers ...string) {
	t.Helper()
	raw, ct := getRaw(ctx, t, hc, url, "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io")
	if !strings.HasPrefix(ct, "application/vnd.kubernetes.protobuf") {
		t.Fatalf("expected protobuf Content-Type for PartialObjectMetadataList %s, got %q", url, ct)
	}
	decodeProtobufPartialList(t, url, raw, wantName, wantNS, wantUID, markers...)
}

// assertNegotiatedPartialList sends client-go metadata client's Accept list
// (protobuf PartialObjectMetadataList, then JSON) and strictly decodes the
// negotiated representation. It returns the response Content-Type.
func assertNegotiatedPartialList(ctx context.Context, t *testing.T, hc *http.Client, url, wantName, wantNS string, wantUID types.UID, markers ...string) string {
	t.Helper()
	raw, ct := getRaw(ctx, t, hc, url,
		"application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1")
	switch {
	case strings.HasPrefix(ct, "application/vnd.kubernetes.protobuf"):
		decodeProtobufPartialList(t, url, raw, wantName, wantNS, wantUID, markers...)
	case strings.HasPrefix(ct, "application/json"):
		decodeJSONPartialList(t, url, raw, wantName, wantNS, wantUID, markers...)
	default:
		t.Fatalf("unexpected negotiated Content-Type %q for PartialObjectMetadataList %s", ct, url)
	}
	return ct
}

func decodeProtobufPartialList(t *testing.T, url string, raw []byte, wantName, wantNS string, wantUID types.UID, markers ...string) {
	t.Helper()
	magic := []byte{'k', '8', 's', 0x00}
	if !bytes.HasPrefix(raw, magic) {
		t.Fatalf("expected k8s\\x00 protobuf magic prefix on %s", url)
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(raw[len(magic):]); err != nil {
		t.Fatalf("decode runtime.Unknown envelope from %s: %v", url, err)
	}
	if unk.APIVersion != "meta.k8s.io/v1" || unk.Kind != "PartialObjectMetadataList" {
		t.Fatalf("expected Unknown TypeMeta meta.k8s.io/v1 PartialObjectMetadataList from %s, got %s %s", url, unk.APIVersion, unk.Kind)
	}

	pbScheme := runtime.NewScheme()
	metav1.AddMetaToScheme(pbScheme)
	obj, gvk, err := protobuf.NewSerializer(pbScheme, pbScheme).Decode(raw, nil, nil)
	if err != nil {
		t.Fatalf("protobuf serializer decode %s: %v", url, err)
	}
	if want := (schema.GroupVersionKind{Group: "meta.k8s.io", Version: "v1", Kind: "PartialObjectMetadataList"}); gvk == nil || *gvk != want {
		t.Fatalf("expected decoded GVK %v from %s, got %v", want, url, gvk)
	}
	list, ok := obj.(*metav1.PartialObjectMetadataList)
	if !ok {
		t.Fatalf("expected *metav1.PartialObjectMetadataList from %s, got %T", url, obj)
	}
	found := false
	for i := range list.Items {
		if list.Items[i].Name == wantName {
			if list.Items[i].UID != wantUID || list.Items[i].Namespace != wantNS {
				t.Fatalf("protobuf PartialObjectMetadataList item %s: uid=%s ns=%q, want uid=%s ns=%q", wantName, list.Items[i].UID, list.Items[i].Namespace, wantUID, wantNS)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("protobuf PartialObjectMetadataList %s missing item %s (%d items)", url, wantName, len(list.Items))
	}
	// Payload values of data/spec/status must not appear anywhere in the bytes.
	assertNoMarkers(t, "protobuf PartialObjectMetadataList "+url, raw, markers...)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
