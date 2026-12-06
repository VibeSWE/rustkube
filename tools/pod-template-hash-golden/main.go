//go:build ignore

// Command pod-template-hash-golden produces the golden `pod-template-hash` and
// `ControllerRevision` (`getPatch` + `HashControllerRevision`) vectors pinned
// by rk-controller-manager's `template_hash` tests, using the REAL upstream
// `k8s.io/kubernetes/pkg/controller.ComputeHash`,
// `k8s.io/kubernetes/pkg/controller/history.HashControllerRevision`,
// StatefulSet `getPatch` (`encoding/json`), and DaemonSet `getPatch`
// (`k8s.io/apimachinery/pkg/util/json`).
//
// It must be built inside a Kubernetes v1.37.3 source checkout (it imports
// `k8s.io/kubernetes/pkg/controller`); run.sh copies it there.
//
// Every template is decoded from JSON and then round-tripped through
// protobuf, because kube-controller-manager's informers decode objects from
// protobuf: that is the Go value upstream really hashes (empty lists/maps
// become nil, quantities are re-parsed from their `String()` form).
//
//	go run ./cmd/pod-template-hash-golden corpus <corpus.json>   > golden.json
//	go run ./cmd/pod-template-hash-golden deployments <list.json> # ns/name hash per Deployment
//	go run ./cmd/pod-template-hash-golden statefulsets <list.json> # ns/name rev-name per StatefulSet
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/kubernetes/pkg/controller"
	"k8s.io/kubernetes/pkg/controller/history"
	"k8s.io/utils/dump"
)

var patchCodec = scheme.Codecs.LegacyCodec(appsv1.SchemeGroupVersion)

type corpusCase struct {
	Name           string          `json:"name"`
	CollisionCount *int32          `json:"collisionCount"`
	Deploy         bool            `json:"deploy"`
	PinDump        bool            `json:"pinDump"`
	Template       json.RawMessage `json:"template"`
}

type golden struct {
	Name             string          `json:"name"`
	CollisionCount   *int32          `json:"collisionCount"`
	Hash             string          `json:"hash"`
	Dump             string          `json:"dump,omitempty"`
	StsPatch         string          `json:"stsPatch"`
	StsRevisionHash  string          `json:"stsRevisionHash"`
	StsRevisionHash0 string          `json:"stsRevisionHash0,omitempty"`
	DsPatch          string          `json:"dsPatch,omitempty"`
	Template         json.RawMessage `json:"template"`
}

func protoRoundTrip(t *v1.PodTemplateSpec) v1.PodTemplateSpec {
	b, err := t.Marshal()
	if err != nil {
		panic(err)
	}
	var out v1.PodTemplateSpec
	if err := out.Unmarshal(b); err != nil {
		panic(err)
	}
	return out
}

// Exact copy of pkg/controller/statefulset/stateful_set_utils.go:552-571 getPatch.
func stsGetPatch(set *appsv1.StatefulSet) []byte {
	data, err := runtime.Encode(patchCodec, set)
	if err != nil {
		panic(err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		panic(err)
	}
	objCopy := make(map[string]interface{})
	specCopy := make(map[string]interface{})
	spec := raw["spec"].(map[string]interface{})
	template := spec["template"].(map[string]interface{})
	specCopy["template"] = template
	template["$patch"] = "replace"
	objCopy["spec"] = specCopy
	patch, err := json.Marshal(objCopy)
	if err != nil {
		panic(err)
	}
	return patch
}

// Exact copy of pkg/controller/daemon/update.go:505-526 getPatch.
func dsGetPatch(ds *appsv1.DaemonSet) []byte {
	dsBytes, err := utiljson.Marshal(ds)
	if err != nil {
		panic(err)
	}
	var raw map[string]interface{}
	if err := utiljson.Unmarshal(dsBytes, &raw); err != nil {
		panic(err)
	}
	objCopy := make(map[string]interface{})
	specCopy := make(map[string]interface{})
	spec := raw["spec"].(map[string]interface{})
	template := spec["template"].(map[string]interface{})
	specCopy["template"] = template
	template["$patch"] = "replace"
	objCopy["spec"] = specCopy
	patch, err := utiljson.Marshal(objCopy)
	if err != nil {
		panic(err)
	}
	return patch
}

func decodeStrict(raw []byte, into interface{}) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		panic(fmt.Sprintf("decode %s: %v", raw, err))
	}
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: pod-template-hash-golden corpus|deployments|statefulsets|dump <file>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}
	switch os.Args[1] {
	case "corpus":
		var cases []corpusCase
		decodeStrict(raw, &cases)
		out := make([]golden, 0, len(cases))
		var zero int32
		for _, c := range cases {
			var t v1.PodTemplateSpec
			decodeStrict(c.Template, &t)
			wire := protoRoundTrip(&t)
			stsPatch := stsGetPatch(&appsv1.StatefulSet{
				Spec: appsv1.StatefulSetSpec{Template: wire},
			})
			dsPatch := dsGetPatch(&appsv1.DaemonSet{
				Spec: appsv1.DaemonSetSpec{Template: wire},
			})
			cr := &appsv1.ControllerRevision{Data: runtime.RawExtension{Raw: stsPatch}}
			g := golden{
				Name:            c.Name,
				CollisionCount:  c.CollisionCount,
				Hash:            controller.ComputeHash(&wire, c.CollisionCount),
				StsPatch:        string(stsPatch),
				StsRevisionHash: history.HashControllerRevision(cr, c.CollisionCount),
				Template:        c.Template,
			}
			if c.CollisionCount == nil {
				g.StsRevisionHash0 = history.HashControllerRevision(cr, &zero)
			}
			if !bytes.Equal(dsPatch, stsPatch) {
				g.DsPatch = string(dsPatch)
			}
			if c.PinDump {
				g.Dump = dump.ForHash(wire)
			}
			out = append(out, g)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			panic(err)
		}
	case "deployments":
		var list appsv1.DeploymentList
		if err := json.Unmarshal(raw, &list); err != nil {
			panic(err)
		}
		for i := range list.Items {
			d := &list.Items[i]
			wire := protoRoundTrip(&d.Spec.Template)
			fmt.Printf("%s/%s %s\n", d.Namespace, d.Name, controller.ComputeHash(&wire, d.Status.CollisionCount))
		}
	case "statefulsets":
		var list appsv1.StatefulSetList
		if err := json.Unmarshal(raw, &list); err != nil {
			panic(err)
		}
		for i := range list.Items {
			s := &list.Items[i]
			wire := protoRoundTrip(&s.Spec.Template)
			var cc int32
			if s.Status.CollisionCount != nil {
				cc = *s.Status.CollisionCount
			}
			patch := stsGetPatch(&appsv1.StatefulSet{
				Spec: appsv1.StatefulSetSpec{Template: wire},
			})
			h := history.HashControllerRevision(&appsv1.ControllerRevision{Data: runtime.RawExtension{Raw: patch}}, &cc)
			fmt.Printf("%s/%s %s\n", s.Namespace, s.Name, history.ControllerRevisionName(s.Name, h))
		}
	case "dump":
		var t v1.PodTemplateSpec
		decodeStrict(raw, &t)
		wire := protoRoundTrip(&t)
		fmt.Println(dump.ForHash(wire))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", os.Args[1])
		os.Exit(2)
	}
}
