// Command oracle is the upstream-Kubernetes side of the spike-apigen-wire spike.
//
// It links the real k8s.io/api + k8s.io/apimachinery packages and uses them as the
// source of truth for three jobs:
//
//	oracle gen-rust  <out.rs>      reflect over corev1.Pod/PodList and emit the Rust
//	                               structs + offset-indexed FieldDesc tables (the
//	                               prototype of `xtask apigen`).
//	oracle gen-prost <out.rs>      emit the same types as prost + serde derives (the
//	                               comparison codec for the decision memo).
//	oracle fixtures  <testdata>    run every *.in.json / *.in.pb case through the real
//	                               apiserver serializers and write the expected bytes;
//	                               also generates randomized (randfill) Pod fixtures.
//	oracle expect    <dir>         same as fixtures, for an ad-hoc directory of live
//	                               captures (never committed).
//	oracle unstructured <dir>      expected output, strict findings and rejections for
//	                               x-kubernetes-preserve-unknown-fields documents
//	                               (UnstructuredJSONScheme round trip).
package main

import (
	"bytes"
	"fmt"
	"os"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kjson "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: oracle gen-rust|gen-prost|fixtures|expect|unstructured <path>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "gen-rust":
		err = genRust(os.Args[2])
	case "gen-prost":
		err = genProst(os.Args[2])
	case "fixtures":
		err = genFixtures(os.Args[2], true)
	case "expect":
		err = genFixtures(os.Args[2], false)
	case "unstructured":
		err = genUnstructured(os.Args[2])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
}

// codecs bundles the exact serializers kube-apiserver uses on the wire.
type codecs struct {
	json   *kjson.Serializer
	strict *kjson.Serializer
	pb     *protobuf.Serializer
}

func newCodecs() *codecs {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	return &codecs{
		json:   kjson.NewSerializerWithOptions(kjson.DefaultMetaFactory, scheme, scheme, kjson.SerializerOptions{}),
		strict: kjson.NewSerializerWithOptions(kjson.DefaultMetaFactory, scheme, scheme, kjson.SerializerOptions{Strict: true}),
		pb:     protobuf.NewSerializer(scheme, scheme),
	}
}

// encodeJSON returns the exact wire JSON: the serializer writes through json.Encoder, so
// the compact document is terminated by one '\n', which is part of the response body.
func (c *codecs) encodeJSON(obj runtime.Object) ([]byte, error) {
	var buf bytes.Buffer
	if err := c.json.Encode(obj, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodePB returns the full `k8s\0` + runtime.Unknown envelope.
func (c *codecs) encodePB(obj runtime.Object) ([]byte, error) {
	var buf bytes.Buffer
	if err := c.pb.Encode(obj, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (c *codecs) decodeJSON(data []byte) (runtime.Object, error) {
	obj, _, err := c.json.Decode(data, nil, nil)
	return obj, err
}

func (c *codecs) decodePB(data []byte) (runtime.Object, error) {
	obj, _, err := c.pb.Decode(data, nil, nil)
	return obj, err
}

// strictErrors returns the individual fieldValidation=Strict findings, in upstream order.
func (c *codecs) strictErrors(data []byte) ([]string, error) {
	_, _, err := c.strict.Decode(data, nil, nil)
	if err == nil {
		return nil, nil
	}
	se, ok := runtime.AsStrictDecodingError(err)
	if !ok {
		return nil, err
	}
	var out []string
	for _, e := range se.Errors() {
		out = append(out, e.Error())
	}
	return out, nil
}
