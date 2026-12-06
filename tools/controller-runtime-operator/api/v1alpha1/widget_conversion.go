package v1alpha1

import (
	"fmt"
	"sync/atomic"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	"sigs.k8s.io/controller-runtime/pkg/conversion"
)

var (
	// ConvertToCount counts live v1alpha1 -> v1 conversion webhook calls.
	ConvertToCount atomic.Int64
	// ConvertFromCount counts live v1 -> v1alpha1 conversion webhook calls.
	ConvertFromCount atomic.Int64
)

// ConvertTo converts this v1alpha1 Widget to the hub version (v1).
func (src *Widget) ConvertTo(dstRaw conversion.Hub) error {
	ConvertToCount.Add(1)
	dst, ok := dstRaw.(*v1.Widget)
	if !ok {
		return fmt.Errorf("expected hub *v1.Widget, got %T", dstRaw)
	}
	dst.ObjectMeta = *src.ObjectMeta.DeepCopy()
	// Presence-aware: only an absent size defaults to 1; an explicit 0 is kept.
	var replicas int32 = 1
	if src.Spec.Size != nil {
		replicas = *src.Spec.Size
	}
	dst.Spec = v1.WidgetSpec{
		Title:    src.Spec.DisplayName,
		Replicas: &replicas,
		Tier:     src.Spec.Tier,
		Message:  src.Spec.Message,
	}
	dst.Status = v1.WidgetStatus{
		Ready:              src.Status.Ready,
		ObservedGeneration: src.Status.ObservedGeneration,
		Replicas:           src.Status.Replicas,
		ChildCount:         src.Status.ChildCount,
		Phase:              src.Status.Phase,
	}
	if len(src.Status.Conditions) > 0 {
		dst.Status.Conditions = make([]metav1.Condition, len(src.Status.Conditions))
		copy(dst.Status.Conditions, src.Status.Conditions)
	}
	return nil
}

// ConvertFrom converts from the hub version (v1) to this v1alpha1 Widget.
func (dst *Widget) ConvertFrom(srcRaw conversion.Hub) error {
	ConvertFromCount.Add(1)
	src, ok := srcRaw.(*v1.Widget)
	if !ok {
		return fmt.Errorf("expected hub *v1.Widget, got %T", srcRaw)
	}
	dst.ObjectMeta = *src.ObjectMeta.DeepCopy()
	// Presence-aware: copy replicas (including an explicit 0) into size; an
	// absent replicas stays absent rather than being invented here.
	var size *int32
	if src.Spec.Replicas != nil {
		v := *src.Spec.Replicas
		size = &v
	}
	dst.Spec = WidgetSpec{
		DisplayName: src.Spec.Title,
		Size:        size,
		Tier:        src.Spec.Tier,
		Message:     src.Spec.Message,
	}
	dst.Status = WidgetStatus{
		Ready:              src.Status.Ready,
		ObservedGeneration: src.Status.ObservedGeneration,
		Replicas:           src.Status.Replicas,
		ChildCount:         src.Status.ChildCount,
		Phase:              src.Status.Phase,
	}
	if len(src.Status.Conditions) > 0 {
		dst.Status.Conditions = make([]metav1.Condition, len(src.Status.Conditions))
		copy(dst.Status.Conditions, src.Status.Conditions)
	}
	return nil
}
