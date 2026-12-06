// Package controllers implements the kubebuilder/controller-runtime reconcilers
// for example.rustkube.io Widgets, including finalizers, owned children (both
// built-in ConfigMap and custom WidgetChild), status subresource updates, and
// metadata-only watches.
package controllers

import (
	"context"
	"errors"
	"fmt"
	"sync"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	v1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	// WidgetFinalizer is added to every reconciled Widget and removed after cleanup.
	WidgetFinalizer = "example.rustkube.io/finalizer"
)

// WidgetReconciler reconciles a v1.Widget object.
type WidgetReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// OperatorID tags reconciled resources so leader-election tests can verify
	// which manager instance reconciled a given Widget.
	OperatorID string

	// apiReader reads straight from the apiserver (no cache); set by
	// SetupWithManager and used to recheck the owner before adopting.
	apiReader client.Reader

	mu          sync.Mutex
	finalized   map[types.NamespacedName]int
	reconcileID map[types.NamespacedName]string
}

// NewWidgetReconciler builds a WidgetReconciler with initialized tracking maps.
func NewWidgetReconciler(c client.Client, scheme *runtime.Scheme, operatorID string) *WidgetReconciler {
	return &WidgetReconciler{
		Client:      c,
		Scheme:      scheme,
		OperatorID:  operatorID,
		finalized:   make(map[types.NamespacedName]int),
		reconcileID: make(map[types.NamespacedName]string),
	}
}

// FinalizedCount returns how many times finalizer cleanup ran for key.
func (r *WidgetReconciler) FinalizedCount(key types.NamespacedName) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.finalized[key]
}

// LastOperatorFor returns the OperatorID that last reconciled key.
func (r *WidgetReconciler) LastOperatorFor(key types.NamespacedName) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reconcileID[key]
}

// ChildConfigMapName returns the owned ConfigMap name for a Widget.
func ChildConfigMapName(widgetName string) string {
	return widgetName + "-cm"
}

// ChildWidgetName returns the owned WidgetChild CR name for a Widget.
func ChildWidgetName(widgetName string) string {
	return widgetName + "-child"
}

// errAdoptionRefused aborts a child update whose owner is gone or being deleted.
var errAdoptionRefused = errors.New("owner is being deleted; not adopting child")

// ensureControllerRef sets widget as the controller of obj. A brand-new child
// is simply owned. An existing child without that controller reference (for
// example one the garbage collector just orphaned) is only (re-)adopted after
// an uncached read confirms the owner still exists, has the same UID and is
// not being deleted: upstream ControllerRefManager's RecheckDeletionTimestamp.
// Without it a reconcile running on a stale cached Widget re-adds the
// ownerReference after an Orphan delete stripped it, and GC then deletes the
// child its owner asked to orphan.
func (r *WidgetReconciler) ensureControllerRef(ctx context.Context, widget *v1.Widget, obj client.Object) error {
	if obj.GetResourceVersion() != "" && !metav1.IsControlledBy(obj, widget) && r.apiReader != nil {
		var fresh v1.Widget
		if err := r.apiReader.Get(ctx, client.ObjectKeyFromObject(widget), &fresh); err != nil {
			if apierrors.IsNotFound(err) {
				return errAdoptionRefused
			}
			return err
		}
		if fresh.UID != widget.UID || !fresh.DeletionTimestamp.IsZero() {
			return errAdoptionRefused
		}
	}
	return ctrl.SetControllerReference(widget, obj, r.Scheme)
}

// Reconcile drives Widget desired state, finalizers, owned children, and status.
func (r *WidgetReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var widget v1.Widget
	if err := r.Get(ctx, req.NamespacedName, &widget); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	// Deletion / finalizer cleanup path.
	if !widget.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(&widget, WidgetFinalizer) {
			r.mu.Lock()
			r.finalized[req.NamespacedName]++
			r.mu.Unlock()

			controllerutil.RemoveFinalizer(&widget, WidgetFinalizer)
			if err := r.Update(ctx, &widget); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	// Ensure finalizer is installed before creating owned children.
	if !controllerutil.ContainsFinalizer(&widget, WidgetFinalizer) {
		controllerutil.AddFinalizer(&widget, WidgetFinalizer)
		if err := r.Update(ctx, &widget); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{Requeue: true}, nil
	}

	// Reconcile owned built-in ConfigMap child.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ChildConfigMapName(widget.Name),
			Namespace: widget.Namespace,
		},
	}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		if cm.Labels == nil {
			cm.Labels = make(map[string]string)
		}
		cm.Labels["example.rustkube.io/widget"] = widget.Name
		if r.OperatorID != "" {
			cm.Labels["example.rustkube.io/operator"] = r.OperatorID
		}
		cm.Data = map[string]string{
			"title":   widget.Spec.Title,
			"tier":    widget.Spec.Tier,
			"message": widget.Spec.Message,
		}
		return r.ensureControllerRef(ctx, &widget, cm)
	}); errors.Is(err, errAdoptionRefused) {
		return ctrl.Result{}, nil
	} else if err != nil {
		return ctrl.Result{}, fmt.Errorf("reconcile child ConfigMap: %w", err)
	}

	// Reconcile owned custom resource WidgetChild.
	child := &v1.WidgetChild{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ChildWidgetName(widget.Name),
			Namespace: widget.Namespace,
		},
	}
	if _, err := controllerutil.CreateOrUpdate(ctx, r.Client, child, func() error {
		if child.Labels == nil {
			child.Labels = make(map[string]string)
		}
		child.Labels["example.rustkube.io/widget"] = widget.Name
		child.Spec = v1.WidgetChildSpec{
			ParentName: widget.Name,
			Payload:    fmt.Sprintf("%s:%s", widget.Spec.Title, widget.Spec.Tier),
		}
		return r.ensureControllerRef(ctx, &widget, child)
	}); errors.Is(err, errAdoptionRefused) {
		return ctrl.Result{}, nil
	} else if err != nil {
		return ctrl.Result{}, fmt.Errorf("reconcile WidgetChild: %w", err)
	}

	// Update /status subresource.
	var replicas int32 = 1
	if widget.Spec.Replicas != nil {
		replicas = *widget.Spec.Replicas
	}
	widget.Status.Ready = true
	widget.Status.ObservedGeneration = widget.Generation
	widget.Status.Replicas = replicas
	widget.Status.ChildCount = 2
	widget.Status.Phase = "Active"
	meta.SetStatusCondition(&widget.Status.Conditions, metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		ObservedGeneration: widget.Generation,
		Reason:             "Reconciled",
		Message:            fmt.Sprintf("reconciled by %s", r.OperatorID),
	})
	if err := r.Status().Update(ctx, &widget); err != nil {
		return ctrl.Result{}, fmt.Errorf("update Widget status: %w", err)
	}

	r.mu.Lock()
	r.reconcileID[req.NamespacedName] = r.OperatorID
	r.mu.Unlock()
	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *WidgetReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.apiReader = mgr.GetAPIReader()
	b := ctrl.NewControllerManagedBy(mgr)
	if r.OperatorID != "" {
		b = b.Named("widget-" + r.OperatorID)
	}
	return b.
		For(&v1.Widget{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&v1.WidgetChild{}).
		Complete(r)
}

// MetadataWatcherReconciler proves controller-runtime metadata-only informers
// (`builder.OnlyMetadata` / `metav1.PartialObjectMetadata`) work for both
// built-in resources (ConfigMap/Secret) and custom resources (Widget).
type MetadataWatcherReconciler struct {
	client.Client
	TargetGVK schema.GroupVersionKind
	Name      string

	mu       sync.Mutex
	observed map[types.NamespacedName]metav1.ObjectMeta
	deleted  map[types.NamespacedName]bool
}

// NewMetadataWatcherReconciler constructs a metadata-only reconciler for gvk.
func NewMetadataWatcherReconciler(c client.Client, name string, gvk schema.GroupVersionKind) *MetadataWatcherReconciler {
	return &MetadataWatcherReconciler{
		Client:    c,
		TargetGVK: gvk,
		Name:      name,
		observed:  make(map[types.NamespacedName]metav1.ObjectMeta),
		deleted:   make(map[types.NamespacedName]bool),
	}
}

// Observed returns the last cached ObjectMeta observed via PartialObjectMetadata.
func (m *MetadataWatcherReconciler) Observed(key types.NamespacedName) (metav1.ObjectMeta, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.observed[key]
	return v, ok
}

// WasDeleted reports whether the metadata-only informer observed deletion of key.
func (m *MetadataWatcherReconciler) WasDeleted(key types.NamespacedName) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deleted[key]
}

// Reconcile reads the object from the manager's metadata-only cache using
// metav1.PartialObjectMetadata.
func (m *MetadataWatcherReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	partial := &metav1.PartialObjectMetadata{}
	partial.SetGroupVersionKind(m.TargetGVK)
	if err := m.Get(ctx, req.NamespacedName, partial); err != nil {
		if apierrors.IsNotFound(err) {
			m.mu.Lock()
			m.deleted[req.NamespacedName] = true
			m.mu.Unlock()
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	m.mu.Lock()
	m.observed[req.NamespacedName] = *partial.ObjectMeta.DeepCopy()
	delete(m.deleted, req.NamespacedName)
	m.mu.Unlock()
	return ctrl.Result{}, nil
}

// SetupWithManager registers a metadata-only informer (`builder.OnlyMetadata`).
func (m *MetadataWatcherReconciler) SetupWithManager(mgr ctrl.Manager) error {
	obj := &metav1.PartialObjectMetadata{}
	obj.SetGroupVersionKind(m.TargetGVK)
	return ctrl.NewControllerManagedBy(mgr).
		Named(m.Name).
		Watches(
			obj,
			handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
				return []reconcile.Request{{
					NamespacedName: types.NamespacedName{
						Namespace: o.GetNamespace(),
						Name:      o.GetName(),
					},
				}}
			}),
			builder.OnlyMetadata,
		).
		Complete(m)
}
