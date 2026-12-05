package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// WidgetChildSpec defines the desired state of a WidgetChild owned by a Widget.
type WidgetChildSpec struct {
	// ParentName records the owning Widget name.
	ParentName string `json:"parentName"`

	// Payload carries reconciled configuration from the parent Widget.
	Payload string `json:"payload,omitempty"`
}

// WidgetChildStatus defines the observed state of a WidgetChild.
type WidgetChildStatus struct {
	// Synced indicates the child was synced by the WidgetReconciler.
	Synced bool `json:"synced,omitempty"`
}

// WidgetChild is a child custom resource owned by a Widget, proving that
// ownerReference garbage collection cascades across CR-to-CR ownership links.
type WidgetChild struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WidgetChildSpec   `json:"spec,omitempty"`
	Status WidgetChildStatus `json:"status,omitempty"`
}

// DeepCopyInto copies the receiver into out.
func (in *WidgetChild) DeepCopyInto(out *WidgetChild) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	out.Spec = in.Spec
	out.Status = in.Status
}

// DeepCopy returns a deep copy of WidgetChild.
func (in *WidgetChild) DeepCopy() *WidgetChild {
	if in == nil {
		return nil
	}
	out := new(WidgetChild)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *WidgetChild) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

// WidgetChildList contains a list of WidgetChildren.
type WidgetChildList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WidgetChild `json:"items"`
}

// DeepCopyInto copies the receiver into out.
func (in *WidgetChildList) DeepCopyInto(out *WidgetChildList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		in, out := &in.Items, &out.Items
		*out = make([]WidgetChild, len(*in))
		for i := range *in {
			(*in)[i].DeepCopyInto(&(*out)[i])
		}
	}
}

// DeepCopy returns a deep copy of WidgetChildList.
func (in *WidgetChildList) DeepCopy() *WidgetChildList {
	if in == nil {
		return nil
	}
	out := new(WidgetChildList)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (in *WidgetChildList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func init() {
	SchemeBuilder.Register(&WidgetChild{}, &WidgetChildList{})
}
