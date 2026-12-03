package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// genUnstructured writes X.out.json for every X.in.json in dir: the bytes kube-apiserver
// emits for an object whose schema sets x-kubernetes-preserve-unknown-fields (custom
// resources are decoded and re-encoded as unstructured map[string]interface{} content via
// UnstructuredJSONScheme: keys sorted, last duplicate wins, int64 kept, other numbers as
// float64).
func genUnstructured(dir string) error {
	ins, err := filepath.Glob(filepath.Join(dir, "*.in.json"))
	if err != nil {
		return err
	}
	for _, in := range ins {
		data, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		obj, _, err := unstructured.UnstructuredJSONScheme.Decode(data, nil, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", in, err)
		}
		out, err := runtime.Encode(unstructured.UnstructuredJSONScheme, obj)
		if err != nil {
			return fmt.Errorf("%s: %w", in, err)
		}
		out = []byte(strings.TrimSuffix(string(out), "\n"))
		if err := os.WriteFile(strings.TrimSuffix(in, ".in.json")+".out.json", out, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("oracle: %d unstructured cases under %s\n", len(ins), dir)
	return nil
}
