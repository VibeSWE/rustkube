package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/randfill"
)

// Fixture layout (all paths relative to one case base name X):
//
//	X.in.json | X.in.pb   input bytes (hand-written, randomized, or live-captured)
//	X.out.json            upstream JSON of decode(input)            (omitted when == X.in.json)
//	X.out.pb              upstream k8s\0 protobuf of decode(input)  (omitted when == X.in.pb)
//	X.pb2json.json        upstream JSON of decode(X.out.pb)         (omitted when == out.json)
//	X.json2pb.pb          upstream protobuf of decode(X.out.json)   (omitted when == out.pb)
//	X.pb2pb.pb            upstream protobuf of decode(X.out.pb)     (omitted when == out.pb)
//	X.json2json.json      upstream JSON of decode(X.out.json)       (omitted when == out.json)
//	X.strict.txt          fieldValidation=Strict findings, one per line (omitted when none)
//	X.error.txt           upstream decode error (the input must be rejected)
func genFixtures(dir string, fuzz bool) error {
	c := newCodecs()
	if fuzz {
		if err := genFuzz(c, filepath.Join(dir, "fuzz")); err != nil {
			return err
		}
		if err := genCrafted(filepath.Join(dir, "cases")); err != nil {
			return err
		}
	}
	n := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// preserve/ holds unstructured (CRD-like) documents; see `oracle unstructured`.
			if d.Name() == "preserve" {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".in.json") || strings.HasSuffix(path, ".in.pb") {
			n++
			if err := processCase(c, path); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
		return nil
	})
	fmt.Printf("oracle: processed %d cases under %s\n", n, dir)
	return err
}

func writeUnlessEqual(path string, data, fallback []byte) error {
	if fallback != nil && bytes.Equal(data, fallback) {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return os.WriteFile(path, data, 0o644)
}

func processCase(c *codecs, path string) error {
	isJSON := strings.HasSuffix(path, ".in.json")
	base := strings.TrimSuffix(strings.TrimSuffix(path, ".in.json"), ".in.pb")
	for _, ext := range []string{".out.json", ".out.pb", ".pb2json.json", ".json2pb.pb", ".pb2pb.pb", ".json2json.json", ".strict.txt", ".error.txt"} {
		_ = os.Remove(base + ext)
	}
	in, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var obj runtime.Object
	if isJSON {
		obj, err = c.decodeJSON(in)
	} else {
		obj, err = c.decodePB(in)
	}
	if err != nil {
		return os.WriteFile(base+".error.txt", []byte(err.Error()+"\n"), 0o644)
	}
	outJSON, err := c.encodeJSON(obj)
	if err != nil {
		return os.WriteFile(base+".error.txt", []byte("encode json: "+err.Error()+"\n"), 0o644)
	}
	outPB, err := c.encodePB(obj)
	if err != nil {
		return err
	}
	fromPB, err := c.decodePB(outPB)
	if err != nil {
		return fmt.Errorf("re-decode pb: %w", err)
	}
	pb2pb, _ := c.encodePB(fromPB)
	pb2json, err := c.encodeJSON(fromPB)
	if err != nil {
		return err
	}
	fromJSON, err := c.decodeJSON(outJSON)
	if err != nil {
		return fmt.Errorf("re-decode json: %w", err)
	}
	j2j, _ := c.encodeJSON(fromJSON)
	json2pb, _ := c.encodePB(fromJSON)

	var inJSON, inPB []byte
	if isJSON {
		inJSON = in
	} else {
		inPB = in
	}
	if err := writeUnlessEqual(base+".out.json", outJSON, inJSON); err != nil {
		return err
	}
	if err := writeUnlessEqual(base+".out.pb", outPB, inPB); err != nil {
		return err
	}
	if err := writeUnlessEqual(base+".pb2json.json", pb2json, outJSON); err != nil {
		return err
	}
	if err := writeUnlessEqual(base+".json2pb.pb", json2pb, outPB); err != nil {
		return err
	}
	// Upstream is not always idempotent (e.g. a non-nil zero *Time marshals to null, which
	// decodes back to nil); record the second hop too so we match it hop for hop.
	if err := writeUnlessEqual(base+".pb2pb.pb", pb2pb, outPB); err != nil {
		return err
	}
	if err := writeUnlessEqual(base+".json2json.json", j2j, outJSON); err != nil {
		return err
	}
	if isJSON {
		errs, err := c.strictErrors(in)
		if err != nil {
			return fmt.Errorf("strict decode: %w", err)
		}
		if len(errs) > 0 {
			return os.WriteFile(base+".strict.txt", []byte(strings.Join(errs, "\n")+"\n"), 0o644)
		}
	}
	return nil
}

// strPieces are concatenated into random strings so the fuzz corpus exercises every
// Go encoding/json escaping rule (HTML-safe escaping, \b \f, control bytes, U+2028/9, non-BMP).
var strPieces = []string{
	"", "a", "nginx", "kube-system", "app.kubernetes.io/name", "<b>&amp;</b>", "\n", "\t", "\r", `"q"`, `\`,
	"\b\f", "\x00\x01\x1f", "é", "日本語", "😀", "\u2028\u2029", "\x7f", " ", "/", "'", "10.42.0.7",
}

func randStr(c randfill.Continue) string {
	var b strings.Builder
	for i, n := 0, c.Intn(4); i < n; i++ {
		b.WriteString(strPieces[c.Intn(len(strPieces))])
	}
	return b.String()
}

func newFiller(seed int64) *randfill.Filler {
	return randfill.New().NilChance(0.55).NumElements(1, 2).RandSource(rand.NewSource(seed)).Funcs(
		func(s *string, c randfill.Continue) { *s = randStr(c) },
		func(q *resource.Quantity, c randfill.Continue) {
			switch c.Intn(4) {
			case 0:
				*q = *resource.NewMilliQuantity(c.Int63n(10_000_000), resource.DecimalSI)
			case 1:
				*q = *resource.NewQuantity(c.Int63n(1<<40), resource.BinarySI)
			case 2:
				*q = *resource.NewScaledQuantity(c.Int63n(1000), resource.Scale(3*c.Intn(6)))
			default:
				*q = resource.MustParse([]string{"100m", "1", "2Gi", "512Mi", "0", "1.5", "1e3", "250m"}[c.Intn(8)])
			}
		},
		func(t *metav1.Time, c randfill.Continue) {
			*t = metav1.Unix(c.Int63n(4_000_000_000), int64(c.Intn(1_000_000_000)))
		},
		func(x *intstr.IntOrString, c randfill.Continue) {
			if c.Bool() {
				*x = intstr.FromInt32(int32(c.Uint32()))
			} else {
				*x = intstr.FromString(randStr(c))
			}
		},
		func(f *metav1.FieldsV1, c randfill.Continue) {
			raws := []string{
				`{"f:metadata":{"f:labels":{".":{},"f:app":{}}}}`,
				`{ "f:spec" : { "f:containers" : { "k:{\"name\":\"app\"}" : { } } } }`,
				`{"f:status":{"f:conditions":{"k:{\"type\":\"Ready\"}":{".":{},"f:status":{}}}},"f:x":"<&>"}`,
			}
			f.Raw = []byte(raws[c.Intn(len(raws))])
		},
	)
}

func genFuzz(c *codecs, dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	const pods = 16
	for i := 0; i < pods; i++ {
		f := newFiller(int64(1000 + i))
		pod := &corev1.Pod{}
		f.Fill(pod)
		pod.TypeMeta = metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"}
		var data []byte
		var err error
		ext := ".in.pb"
		if i%2 == 0 {
			data, err = c.encodePB(pod)
		} else {
			data, err = c.encodeJSON(pod)
			ext = ".in.json"
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("pod-%02d%s", i, ext)), data, 0o644); err != nil {
			return err
		}
	}
	for i := 0; i < 2; i++ {
		f := newFiller(int64(5000 + i))
		list := &corev1.PodList{}
		f.Fill(&list.ListMeta)
		list.TypeMeta = metav1.TypeMeta{Kind: "PodList", APIVersion: "v1"}
		list.Items = make([]corev1.Pod, 2)
		for j := range list.Items {
			f.Fill(&list.Items[j])
		}
		var data []byte
		var err error
		ext := ".in.pb"
		if i == 0 {
			data, err = c.encodePB(list)
		} else {
			data, err = c.encodeJSON(list)
			ext = ".in.json"
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("podlist-%02d%s", i, ext)), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
