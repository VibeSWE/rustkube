// Package webhooks implements kubebuilder/controller-runtime defaulting
// (mutating), validating, and conversion webhooks for example.rustkube.io Widgets.
package webhooks

import (
	"context"
	"fmt"
	"sync/atomic"

	v1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const (
	// MutatePath is the HTTPS path registered for the Widget defaulting webhook.
	MutatePath = "/mutate-example-rustkube-io-v1-widget"
	// ValidatePath is the HTTPS path registered for the Widget validating webhook.
	ValidatePath = "/validate-example-rustkube-io-v1-widget"
	// ConvertPath is the HTTPS path registered for the CRD conversion webhook.
	ConvertPath = "/convert"

	// DefaultedAnnotation marks objects mutated by the defaulting webhook.
	DefaultedAnnotation = "example.rustkube.io/defaulted-by"
	// DefaultTier is populated by the defaulting webhook when spec.tier is empty.
	DefaultTier = "standard"
)

// WidgetWebhook implements controller-runtime Defaulter and Validator for v1.Widget.
type WidgetWebhook struct {
	DefaultCalls  atomic.Int64
	ValidateCalls atomic.Int64
}

var (
	_ admission.Defaulter[*v1.Widget] = (*WidgetWebhook)(nil)
	_ admission.Validator[*v1.Widget] = (*WidgetWebhook)(nil)
)

// Default populates missing optional fields on v1.Widget.
func (w *WidgetWebhook) Default(_ context.Context, obj *v1.Widget) error {
	w.DefaultCalls.Add(1)
	if obj.Spec.Tier == "" {
		obj.Spec.Tier = DefaultTier
	}
	if obj.Spec.Replicas == nil {
		one := int32(1)
		obj.Spec.Replicas = &one
	}
	if obj.Annotations == nil {
		obj.Annotations = make(map[string]string)
	}
	obj.Annotations[DefaultedAnnotation] = "widget-webhook"
	return nil
}

// ValidateCreate validates newly created v1.Widget resources.
func (w *WidgetWebhook) ValidateCreate(_ context.Context, obj *v1.Widget) (admission.Warnings, error) {
	w.ValidateCalls.Add(1)
	return validateWidget(obj)
}

// ValidateUpdate validates updates to v1.Widget resources.
func (w *WidgetWebhook) ValidateUpdate(_ context.Context, _, newObj *v1.Widget) (admission.Warnings, error) {
	w.ValidateCalls.Add(1)
	return validateWidget(newObj)
}

// ValidateDelete allows deletion of v1.Widget resources.
func (w *WidgetWebhook) ValidateDelete(_ context.Context, _ *v1.Widget) (admission.Warnings, error) {
	w.ValidateCalls.Add(1)
	return nil, nil
}

func validateWidget(obj *v1.Widget) (admission.Warnings, error) {
	if obj.Spec.Title == "" {
		return nil, fmt.Errorf("spec.title must not be empty")
	}
	if obj.Spec.Title == "forbidden" {
		return nil, fmt.Errorf("title %q is prohibited by widget validator", obj.Spec.Title)
	}
	if obj.Spec.Replicas != nil {
		if *obj.Spec.Replicas < 0 || *obj.Spec.Replicas > 100 {
			return nil, fmt.Errorf("spec.replicas %d out of allowed range [0, 100]", *obj.Spec.Replicas)
		}
	}
	var warnings admission.Warnings
	if obj.Spec.Tier == "experimental" {
		warnings = append(warnings, "tier \"experimental\" is subject to change")
	}
	return warnings, nil
}

// SetupWebhookWithManager registers the defaulting, validating, and conversion
// webhooks for Widget with the controller-runtime manager.
func (w *WidgetWebhook) SetupWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &v1.Widget{}).
		WithDefaulter(w).
		WithDefaulterCustomPath(MutatePath).
		WithValidator(w).
		WithValidatorCustomPath(ValidatePath).
		Complete()
}
