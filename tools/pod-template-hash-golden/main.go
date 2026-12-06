//go:build ignore

// Command pod-template-hash-golden produces the golden `pod-template-hash`
// vectors pinned by rk-controller-manager's `template_hash` tests, using the
// REAL upstream `k8s.io/kubernetes/pkg/controller.ComputeHash` (fnv32a over
// `dump.ForHash`, i.e. go-spew `%#v`, plus the collisionCount bytes, then
// `rand.SafeEncodeString`).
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
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/kubernetes/pkg/controller"
	"k8s.io/utils/dump"
)

type corpusCase struct {
	Name           string          `json:"name"`
	CollisionCount *int32          `json:"collisionCount"`
	Deploy         bool            `json:"deploy"`
	PinDump        bool            `json:"pinDump"`
	Template       json.RawMessage `json:"template"`
}

type golden struct {
	Name           string          `json:"name"`
	CollisionCount *int32          `json:"collisionCount"`
	Hash           string          `json:"hash"`
	Dump           string          `json:"dump,omitempty"`
	Template       json.RawMessage `json:"template"`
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

func decodeStrict(raw []byte, into interface{}) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		panic(fmt.Sprintf("decode %s: %v", raw, err))
	}
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: pod-template-hash-golden corpus|deployments <file>")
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
		for _, c := range cases {
			var t v1.PodTemplateSpec
			decodeStrict(c.Template, &t)
			wire := protoRoundTrip(&t)
			g := golden{Name: c.Name, CollisionCount: c.CollisionCount, Template: c.Template,
				Hash: controller.ComputeHash(&wire, c.CollisionCount)}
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
