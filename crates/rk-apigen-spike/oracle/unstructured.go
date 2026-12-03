package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	sjson "sigs.k8s.io/json"
)

// genUnstructured writes, for every X.in.json in dir, the bytes kube-apiserver produces for
// an object whose schema sets x-kubernetes-preserve-unknown-fields (custom resources are
// decoded and re-encoded as unstructured map[string]interface{} content via
// UnstructuredJSONScheme: keys sorted, last duplicate wins, int64 kept, other numbers as
// float64):
//
//	X.out.json    the encoded wire bytes (json.Encoder output, trailing '\n' included)
//	X.json2json.json  decode + encode of X.out.json, when it differs from X.out.json
//	              (e.g. a float -0 is written as `-0`, which PreserveInts re-reads as int 0)
//	X.strict.txt  fieldValidation=Strict findings, one per line (omitted when none): the
//	              JSON serializer's strict path for unstructured objects is
//	              sigs.k8s.io/json UnmarshalStrict into map[string]interface{}
//	X.error.txt   the decode error when upstream rejects the document
func genUnstructured(dir string) error {
	ins, err := filepath.Glob(filepath.Join(dir, "*.in.json"))
	if err != nil {
		return err
	}
	for _, in := range ins {
		base := strings.TrimSuffix(in, ".in.json")
		for _, ext := range []string{".out.json", ".json2json.json", ".strict.txt", ".error.txt"} {
			_ = os.Remove(base + ext)
		}
		data, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		obj, _, err := unstructured.UnstructuredJSONScheme.Decode(data, nil, nil)
		if err != nil {
			if err := os.WriteFile(base+".error.txt", []byte(err.Error()+"\n"), 0o644); err != nil {
				return err
			}
			continue
		}
		out, err := runtime.Encode(unstructured.UnstructuredJSONScheme, obj)
		if err != nil {
			return fmt.Errorf("%s: %w", in, err)
		}
		if err := os.WriteFile(base+".out.json", out, 0o644); err != nil {
			return err
		}
		again, _, err := unstructured.UnstructuredJSONScheme.Decode(out, nil, nil)
		if err != nil {
			return fmt.Errorf("%s: re-decode: %w", in, err)
		}
		out2, err := runtime.Encode(unstructured.UnstructuredJSONScheme, again)
		if err != nil {
			return fmt.Errorf("%s: re-encode: %w", in, err)
		}
		if !bytes.Equal(out2, out) {
			if err := os.WriteFile(base+".json2json.json", out2, 0o644); err != nil {
				return err
			}
		}
		var m map[string]interface{}
		strictErrs, err := sjson.UnmarshalStrict(data, &m)
		if err != nil {
			return fmt.Errorf("%s: strict decode: %w", in, err)
		}
		if len(strictErrs) > 0 {
			lines := make([]string, len(strictErrs))
			for i, e := range strictErrs {
				lines[i] = e.Error()
			}
			if err := os.WriteFile(base+".strict.txt", []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
				return err
			}
		}
	}
	fmt.Printf("oracle: %d unstructured cases under %s\n", len(ins), dir)
	return nil
}
