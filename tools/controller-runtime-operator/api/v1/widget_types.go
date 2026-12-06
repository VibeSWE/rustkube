package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// WidgetSpec defines the desired state of a Widget (v1 hub schema).
type WidgetSpec struct {
	// Title is the human-readable widget title (maps to v1alpha1.spec.displayName).
	Title string `json:"title"`

	// Replicas is the desired replica count (maps to v1alpha1.spec.size, exposed via /scale).
	Replicas *int32 `json:"replicas,omitempty"`

	// Tier is defaulted by the mutating webhook when omitted.
	Tier string `json:"tier,omitempty"`

	// Message is an optional payload used to verify updates and Server-Side Apply.
	Message string `json:"message,omitempty"`
}

// WidgetStatus defines the observed state of a Widget.
type WidgetStatus struct {
	// Ready indicates that owned child resources are reconciled.
	Ready bool `json:"ready,omitempty"`

	// ObservedGeneration mirrors metadata.generation once reconciled.
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Replicas mirrors the reconciled replica count (exposed via /scale statusReplicasPath).
	Replicas int32 `json:"replicas,omitempty"`

	// ChildCount is the number of owned child resources managed by the reconciler.
	ChildCount int32 `json:"childCount,omitempty"`

	// Phase is a short summary string surfaced via CRD printer columns.
	Phase string `json:"phase,omitempty"`

	// Conditions report detailed readiness state.
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// Widget is the hub (storage) version of the example.rustkube.io custom resource.
type Widget struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WidgetSpec   `json:"spec,omitempty"`
	Status WidgetStatus `json:"status,omitempty"`
}

// Hub marks v1.Widget as the conversion hub for controller-runtime conversion webhooks.
func (*Widget) Hub() {}

// DeepCopyInto copies the receiver into out.
func (in *WidgetSpec) DeepCopyInto(out *WidgetSpec) {
	*out = *in
	if in.Replicas != nil {
		in, out := &in.Replicas, &out.Replicas
		*out = new(int32)
		**out = **in
	}
}

// DeepCopyInto copies the receiver into out.
func (in *WidgetStatus) DeepCopyInto(out *WidgetStatus) {
	*out = *in
	if in.Conditions != nil {
		in, out := &in.Conditions, &out.Conditions
		*out = make([]metav1.Condition, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopyInto copies the receiver into out.
func (in *Widget) DeepCopyInto(out *Widget) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

// DeepCopy returns a deep copy of Widget.
func (in *Widget) DeepCopy() *Widget {
	if in == nil {
		return nil
	}
	out := new(Widget)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *Widget) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

// WidgetList contains a list of Widgets.
type WidgetList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Widget `json:"items"`
}

// DeepCopyInto copies the receiver into out.
func (in *WidgetList) DeepCopyInto(out *WidgetList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		in, out := &in.Items, &out.Items
		*out = make([]Widget, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopy returns a deep copy of WidgetList.
func (in *WidgetList) DeepCopy() *WidgetList {
	if in == nil {
		return nil
	}
	out := new(WidgetList)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *WidgetList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func init() {
	SchemeBuilder.Register(&Widget{}, &WidgetList{})
}
