package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
)

func i32(v int32) *int32 { return &v }

// TestSizeConversionIsPresenceAware pins the v1 <-> v1alpha1 replicas/size
// mapping: explicit 0 survives both directions; only an absent v1alpha1 size
// defaults to 1 on the way to the hub.
func TestSizeConversionIsPresenceAware(t *testing.T) {
	for _, tc := range []struct {
		name      string
		replicas  *int32
		wantSize  *int32
		wantFinal int32
	}{
		{name: "explicit-zero", replicas: i32(0), wantSize: i32(0), wantFinal: 0},
		{name: "explicit-five", replicas: i32(5), wantSize: i32(5), wantFinal: 5},
		{name: "absent", replicas: nil, wantSize: nil, wantFinal: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := &v1.Widget{
				ObjectMeta: metav1.ObjectMeta{Name: "w", Namespace: "ns"},
				Spec:       v1.WidgetSpec{Title: "t", Replicas: tc.replicas},
			}
			var alpha Widget
			if err := alpha.ConvertFrom(hub); err != nil {
				t.Fatalf("ConvertFrom: %v", err)
			}
			switch {
			case tc.wantSize == nil && alpha.Spec.Size != nil:
				t.Fatalf("expected absent size, got %d", *alpha.Spec.Size)
			case tc.wantSize != nil && (alpha.Spec.Size == nil || *alpha.Spec.Size != *tc.wantSize):
				t.Fatalf("expected size=%d, got %v", *tc.wantSize, alpha.Spec.Size)
			}
			// DeepCopy must not alias the pointer.
			cp := alpha.DeepCopy()
			if alpha.Spec.Size != nil && cp.Spec.Size == alpha.Spec.Size {
				t.Fatalf("DeepCopy aliases spec.size pointer")
			}
			var back v1.Widget
			if err := alpha.ConvertTo(&back); err != nil {
				t.Fatalf("ConvertTo: %v", err)
			}
			if back.Spec.Replicas == nil || *back.Spec.Replicas != tc.wantFinal {
				t.Fatalf("expected round-tripped replicas=%d, got %v", tc.wantFinal, back.Spec.Replicas)
			}
		})
	}
}
