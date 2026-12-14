// Generates upstream Kubernetes v1.37.3 CustomResourceDefinition storage
// fixtures (F-329) with the real kube-apiserver CRD storage codec:
//
//	apiextensions.Codecs.LegacyCodec(v1beta1, v1)
//
// (k8s.io/kubernetes@v1.37.3/pkg/controlplane/apiserver/apiextensions.go:54-56:
// CRDs are stored as apiextensions.k8s.io/v1beta1 JSON). Per fixture <stem>:
//
//   - <stem>.stored.json  the exact etcd value bytes K3s v1.37.3 stores;
//   - <stem>.v1.json      upstream's v1 view of it: decode (v1beta1 defaults,
//     v1beta1 -> internal) then encode as apiextensions.k8s.io/v1;
//   - <stem>.restored.json what K3s writes back for the decoded object
//     (storage re-encode): the expected `migrate export` value.
//
// native.input.json is a v1 CRD as RustKube may hold it (conversion service
// without port, non-canonical raw JSON `1.0` / unsorted keys); native.v1.json
// and native.restored.json are what upstream serves and stores for it.
// widgets.precise.bits holds math.Float64bits(0.9007199254740993), the
// `precise` field's bound and default (F-329 A2-1).
//
// `go run gen.go check <dir> <fixtures>` decodes every <stem>.exported.json in
// <dir> (written by the Rust export tests) with the upstream storage codec and
// requires upstream's v1 view of it to equal <fixtures>/<stem>.v1.json, both
// decoded with apimachinery util/json (exact int64).
//
// widgets/gadgets are created through the v1 API (internal -> storage), the
// shape every CRD of a current cluster has. oldies/relics are legacy
// pre-1.22 v1beta1 objects (written verbatim, no defaults) exercising the
// decode-time defaults: top-level `version` only, no scope/singular/listKind,
// and (relics) no preserveUnknownFields, which upstream defaults to true.
//
// Run from a scratch module requiring k8s.io/apiextensions-apiserver@v0.37.3
// and k8s.io/apimachinery@v0.37.3:
//
//	go run /path/to/gen.go /path/to/crates/rustkube/tests/fixtures/crd_v1beta1
package main

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/install"
	v1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/runtime/serializer/json"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func ptr[T any](v T) *T { return &v }

func raw(s string) *v1.JSON { return &v1.JSON{Raw: []byte(s)} }

var ts = metav1.NewTime(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))

func widgetSchema() *v1.CustomResourceValidation {
	return &v1.CustomResourceValidation{OpenAPIV3Schema: &v1.JSONSchemaProps{
		Type:    "object",
		Example: raw(`{"spec":{"size":3}}`),
		Properties: map[string]v1.JSONSchemaProps{
			"spec": {
				Type:     "object",
				Required: []string{"size"},
				Properties: map[string]v1.JSONSchemaProps{
					"size":  {Type: "integer", Format: "int32", Minimum: ptr(1.0), Maximum: ptr(100.0), Default: raw(`3`)},
					"ratio": {Type: "number", MultipleOf: ptr(0.5), Default: raw(`1.5`)},
					"big":   {Type: "number", Default: raw(`1e+21`)},
					"precise": {
						Type: "number", Maximum: ptr(0.9007199254740993),
						Default: raw(`0.9007199254740993`),
					},
					// int64 values must survive exactly: adjacent integers
					// above 2^53 and both int64 limits (F-329 A2-R2-4).
					"count": {
						Type: "integer", Format: "int64", Default: raw(`9007199254740993`),
						Enum: []v1.JSON{
							{Raw: []byte(`9007199254740992`)}, {Raw: []byte(`9007199254740993`)},
							{Raw: []byte(`9223372036854775807`)}, {Raw: []byte(`-9223372036854775808`)},
						},
					},
					"limits": {
						Type:                   "object",
						XPreserveUnknownFields: ptr(true),
						Default:                raw(`{"max":9223372036854775807,"min":-9223372036854775808}`),
						Example:                raw(`{"near":[9007199254740992,9007199254740993],"max":9223372036854775807,"min":-9223372036854775808}`),
					},
					// A float64 whose shortest digits tie: Go writes
					// 1000000000000000.2 (F-329 A2-R2-5).
					"tie": {
						Type: "number", Default: raw(`1000000000000000.25`),
						Enum: []v1.JSON{{Raw: []byte(`1000000000000000.25`)}, {Raw: []byte(`0.5`)}},
					},
					"color": {Type: "string", Enum: []v1.JSON{{Raw: []byte(`"red"`)}, {Raw: []byte(`"blue"`)}}, Default: raw(`"red"`)},
					"label": {Type: "string", Default: raw(`"<a & b>"`), Pattern: `^[^\n]*$`},
					"port": {
						XIntOrString: true,
						AnyOf:        []v1.JSONSchemaProps{{Type: "integer"}, {Type: "string"}},
					},
					"config": {
						Type:                   "object",
						XPreserveUnknownFields: ptr(true),
						Default:                raw(`{"b":1,"a":[1,"x",null]}`),
					},
					"items": {
						Type:         "array",
						XListType:    ptr("map"),
						XListMapKeys: []string{"name"},
						Items: &v1.JSONSchemaPropsOrArray{Schema: &v1.JSONSchemaProps{
							Type:     "object",
							Required: []string{"name"},
							Properties: map[string]v1.JSONSchemaProps{
								"name":  {Type: "string"},
								"value": {Type: "string"},
							},
						}},
					},
				},
				XValidations: v1.ValidationRules{{
					Rule:    "self.size <= 100",
					Message: "size must be at most 100",
				}},
			},
			"status": {
				Type: "object",
				Properties: map[string]v1.JSONSchemaProps{
					"replicas": {Type: "integer"},
					"selector": {Type: "string"},
					"phase":    {Type: "string"},
				},
			},
		},
	}}
}

func widgets() *v1.CustomResourceDefinition {
	sub := &v1.CustomResourceSubresources{
		Status: &v1.CustomResourceSubresourceStatus{},
		Scale: &v1.CustomResourceSubresourceScale{
			SpecReplicasPath:   ".spec.size",
			StatusReplicasPath: ".status.replicas",
			LabelSelectorPath:  ptr(".status.selector"),
		},
	}
	cols := []v1.CustomResourceColumnDefinition{
		{Name: "Size", Type: "integer", JSONPath: ".spec.size"},
		{Name: "Phase", Type: "string", Description: "Current phase", Priority: 1, JSONPath: ".status.phase"},
		{Name: "Age", Type: "date", JSONPath: ".metadata.creationTimestamp"},
	}
	sel := []v1.SelectableField{{JSONPath: ".spec.color"}}
	names := v1.CustomResourceDefinitionNames{
		Plural: "widgets", Singular: "widget", Kind: "Widget", ListKind: "WidgetList",
		ShortNames: []string{"wd"}, Categories: []string{"all"},
	}
	return &v1.CustomResourceDefinition{
		TypeMeta: metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "widgets.example.com",
			UID:               "0b6f2a54-1d1e-4c37-9a0e-5f8a7c1d2e01",
			Generation:        3,
			CreationTimestamp: ts,
			Labels:            map[string]string{"app.kubernetes.io/name": "widget-operator"},
			Annotations:       map[string]string{"controller-gen.kubebuilder.io/version": "v0.16.0"},
			ManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: "kubectl", Operation: metav1.ManagedFieldsOperationApply,
				APIVersion: "apiextensions.k8s.io/v1", Time: &ts, FieldsType: "FieldsV1",
				FieldsV1: &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:group":{}}}`)},
			}},
		},
		Spec: v1.CustomResourceDefinitionSpec{
			Group: "example.com",
			Names: names,
			Scope: v1.NamespaceScoped,
			Versions: []v1.CustomResourceDefinitionVersion{
				{
					Name: "v1alpha1", Served: true, Storage: false, Deprecated: true,
					DeprecationWarning: ptr("example.com/v1alpha1 Widget is deprecated; use example.com/v1"),
					Schema:             widgetSchema(), Subresources: sub, AdditionalPrinterColumns: cols, SelectableFields: sel,
				},
				{
					Name: "v1", Served: true, Storage: true,
					Schema: widgetSchema(), Subresources: sub, AdditionalPrinterColumns: cols, SelectableFields: sel,
				},
			},
			Conversion: &v1.CustomResourceConversion{
				Strategy: v1.WebhookConverter,
				Webhook: &v1.WebhookConversion{
					ClientConfig: &v1.WebhookClientConfig{
						Service: &v1.ServiceReference{
							Namespace: "widget-system", Name: "widget-webhook",
							Path: ptr("/convert"), Port: ptr[int32](9443),
						},
						CABundle: []byte("-----BEGIN CERTIFICATE-----\nMIIBfixture\n-----END CERTIFICATE-----\n"),
					},
					ConversionReviewVersions: []string{"v1", "v1beta1"},
				},
			},
			PreserveUnknownFields: false,
		},
		Status: v1.CustomResourceDefinitionStatus{
			Conditions: []v1.CustomResourceDefinitionCondition{
				{Type: v1.NamesAccepted, Status: v1.ConditionTrue, LastTransitionTime: ts, Reason: "NoConflicts", Message: "no conflicts found"},
				{Type: v1.Established, Status: v1.ConditionTrue, LastTransitionTime: ts, Reason: "InitialNamesAccepted", Message: "the initial names have been accepted"},
			},
			AcceptedNames:  names,
			StoredVersions: []string{"v1alpha1", "v1"},
		},
	}
}

func gadgetSchema(extra string) *v1.CustomResourceValidation {
	props := map[string]v1.JSONSchemaProps{"model": {Type: "string"}}
	props[extra] = v1.JSONSchemaProps{Type: "integer", Default: raw(`0`)}
	return &v1.CustomResourceValidation{OpenAPIV3Schema: &v1.JSONSchemaProps{
		Type: "object",
		Properties: map[string]v1.JSONSchemaProps{
			"spec":   {Type: "object", Properties: props},
			"status": {Type: "object", XPreserveUnknownFields: ptr(true)},
		},
	}}
}

func gadgets() *v1.CustomResourceDefinition {
	names := v1.CustomResourceDefinitionNames{Plural: "gadgets", Singular: "gadget", Kind: "Gadget", ListKind: "GadgetList"}
	return &v1.CustomResourceDefinition{
		TypeMeta: metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition"},
		ObjectMeta: metav1.ObjectMeta{
			Name: "gadgets.example.com", UID: "0b6f2a54-1d1e-4c37-9a0e-5f8a7c1d2e02",
			Generation: 1, CreationTimestamp: ts,
		},
		Spec: v1.CustomResourceDefinitionSpec{
			Group: "example.com",
			Names: names,
			Scope: v1.ClusterScoped,
			Versions: []v1.CustomResourceDefinitionVersion{
				{
					Name: "v1", Served: true, Storage: false, Schema: gadgetSchema("legacyCount"),
					AdditionalPrinterColumns: []v1.CustomResourceColumnDefinition{{Name: "Model", Type: "string", JSONPath: ".spec.model"}},
				},
				{
					Name: "v2", Served: true, Storage: true, Schema: gadgetSchema("count"),
					Subresources: &v1.CustomResourceSubresources{Status: &v1.CustomResourceSubresourceStatus{}},
					AdditionalPrinterColumns: []v1.CustomResourceColumnDefinition{
						{Name: "Model", Type: "string", JSONPath: ".spec.model"},
						{Name: "Count", Type: "integer", Format: "int32", JSONPath: ".spec.count"},
					},
				},
			},
			Conversion: &v1.CustomResourceConversion{
				Strategy: v1.WebhookConverter,
				Webhook: &v1.WebhookConversion{
					ClientConfig:             &v1.WebhookClientConfig{URL: ptr("https://gadget-convert.example.com:8443/convert")},
					ConversionReviewVersions: []string{"v1"},
				},
			},
		},
		Status: v1.CustomResourceDefinitionStatus{
			Conditions: []v1.CustomResourceDefinitionCondition{
				{Type: v1.Established, Status: v1.ConditionTrue, LastTransitionTime: ts, Reason: "InitialNamesAccepted", Message: "the initial names have been accepted"},
			},
			AcceptedNames:  names,
			StoredVersions: []string{"v1", "v2"},
		},
	}
}

// oldies: a legacy v1beta1 object with only the deprecated `version` field and
// top-level validation / subresources / printer columns, preserveUnknownFields
// explicitly false.
func oldies() *v1beta1.CustomResourceDefinition {
	return &v1beta1.CustomResourceDefinition{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1beta1", Kind: "CustomResourceDefinition"},
		ObjectMeta: metav1.ObjectMeta{Name: "oldies.example.com", UID: "0b6f2a54-1d1e-4c37-9a0e-5f8a7c1d2e03", Generation: 1, CreationTimestamp: ts},
		Spec: v1beta1.CustomResourceDefinitionSpec{
			Group:   "example.com",
			Version: "v1",
			Names:   v1beta1.CustomResourceDefinitionNames{Plural: "oldies", Kind: "Oldie"},
			Validation: &v1beta1.CustomResourceValidation{OpenAPIV3Schema: &v1beta1.JSONSchemaProps{
				Type: "object",
				Properties: map[string]v1beta1.JSONSchemaProps{
					"spec": {Type: "object", Properties: map[string]v1beta1.JSONSchemaProps{
						"mode": {Type: "string", Default: &v1beta1.JSON{Raw: []byte(`"auto"`)}},
					}},
					"status": {Type: "object", Properties: map[string]v1beta1.JSONSchemaProps{"ready": {Type: "boolean"}}},
				},
			}},
			Subresources:             &v1beta1.CustomResourceSubresources{Status: &v1beta1.CustomResourceSubresourceStatus{}},
			AdditionalPrinterColumns: []v1beta1.CustomResourceColumnDefinition{{Name: "Mode", Type: "string", JSONPath: ".spec.mode"}},
			PreserveUnknownFields:    ptr(false),
		},
		Status: v1beta1.CustomResourceDefinitionStatus{
			Conditions: []v1beta1.CustomResourceDefinitionCondition{
				{Type: v1beta1.Established, Status: v1beta1.ConditionTrue, LastTransitionTime: ts, Reason: "InitialNamesAccepted", Message: "the initial names have been accepted"},
			},
			AcceptedNames: v1beta1.CustomResourceDefinitionNames{Plural: "oldies", Singular: "oldie", Kind: "Oldie", ListKind: "OldieList"},
		},
	}
}

// relics: a legacy v1beta1 object without preserveUnknownFields (upstream
// defaults it to true on decode: a non-pruning CRD).
func relics() *v1beta1.CustomResourceDefinition {
	return &v1beta1.CustomResourceDefinition{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1beta1", Kind: "CustomResourceDefinition"},
		ObjectMeta: metav1.ObjectMeta{Name: "relics.example.com", UID: "0b6f2a54-1d1e-4c37-9a0e-5f8a7c1d2e04", Generation: 1, CreationTimestamp: ts},
		Spec: v1beta1.CustomResourceDefinitionSpec{
			Group:   "example.com",
			Version: "v1",
			Names:   v1beta1.CustomResourceDefinitionNames{Plural: "relics", Kind: "Relic"},
			Scope:   v1beta1.ClusterScoped,
		},
		Status: v1beta1.CustomResourceDefinitionStatus{
			AcceptedNames:  v1beta1.CustomResourceDefinitionNames{Plural: "relics", Singular: "relic", Kind: "Relic", ListKind: "RelicList"},
			StoredVersions: []string{"v1"},
		},
	}
}

// nativeInput: a v1 CRD as a RustKube store may hold it.
const nativeInput = `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition",
 "metadata":{"name":"natives.example.com","uid":"0b6f2a54-1d1e-4c37-9a0e-5f8a7c1d2e05","generation":2,
  "creationTimestamp":"2026-03-01T12:00:00Z"},
 "spec":{"group":"example.com","scope":"Namespaced",
  "names":{"plural":"natives","singular":"native","kind":"Native","listKind":"NativeList"},
  "versions":[
   {"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object",
    "example":{"spec": {"b": 1, "a": 2.50}},
    "properties":{"spec":{"type":"object","properties":{
     "b":{"type":"number","default":1.0},
     "a":{"type":"number","default":2.50,"enum":[2.50, 3]}}}}}}},
   {"name":"v2","served":true,"storage":false,"schema":{"openAPIV3Schema":{"type":"object",
    "example":{"spec": {"b": 1, "a": 2.50}},
    "properties":{"spec":{"type":"object","properties":{
     "b":{"type":"number","default":1.0},
     "a":{"type":"number","default":2.50,"enum":[2.50, 3]}}}}}}}],
  "conversion":{"strategy":"Webhook","webhook":{"conversionReviewVersions":["v1"],
   "clientConfig":{"service":{"namespace":"native-system","name":"native-webhook"}}}}},
 "status":{"acceptedNames":{"plural":"natives","singular":"native","kind":"Native","listKind":"NativeList"},
  "storedVersions":["v1"]}}`

// canonical decodes like the API server (util/json: integers that fit stay
// int64, so 9007199254740992 != 9007199254740993; other numbers float64).
func canonical(b []byte) interface{} {
	var v interface{}
	must(utiljson.Unmarshal(b, &v))
	return v
}

func check(dir, fixtures string, codecs serializer.CodecFactory, storage, served runtime.Codec) {
	entries, err := os.ReadDir(dir)
	must(err)
	n := 0
	for _, e := range entries {
		stem, ok := strings.CutSuffix(e.Name(), ".exported.json")
		if !ok {
			continue
		}
		exported, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(err)
		obj, err := runtime.Decode(storage, exported)
		if err != nil {
			fmt.Printf("FAIL %s: upstream storage decode: %v\n", stem, err)
			os.Exit(1)
		}
		got, err := runtime.Encode(served, obj)
		must(err)
		want, err := os.ReadFile(filepath.Join(fixtures, stem+".v1.json"))
		must(err)
		if !reflect.DeepEqual(canonical(got), canonical(want)) {
			fmt.Printf("FAIL %s: upstream v1 view differs\n got: %s\nwant: %s\n", stem, got, want)
			os.Exit(1)
		}
		fmt.Printf("ok %s\n", stem)
		n++
	}
	if n == 0 {
		fmt.Println("FAIL: no *.exported.json")
		os.Exit(1)
	}
}

func main() {
	outDir := os.Args[1]
	scheme := runtime.NewScheme()
	install.Install(scheme)
	codecs := serializer.NewCodecFactory(scheme)
	// pkg/controlplane/apiserver/apiextensions.go:54
	storage := codecs.LegacyCodec(v1beta1.SchemeGroupVersion, v1.SchemeGroupVersion)
	served := codecs.LegacyCodec(v1.SchemeGroupVersion)
	plain := json.NewSerializerWithOptions(json.DefaultMetaFactory, scheme, scheme, json.SerializerOptions{})
	if outDir == "check" {
		check(os.Args[2], os.Args[3], codecs, storage, served)
		return
	}

	write := func(stem, suffix string, b []byte) {
		must(os.WriteFile(filepath.Join(outDir, stem+suffix), b, 0o644))
	}
	emit := func(stem string, stored []byte) {
		write(stem, ".stored.json", stored)
		obj, err := runtime.Decode(storage, stored)
		must(err)
		if _, ok := obj.(*apiextensions.CustomResourceDefinition); !ok {
			panic("storage codec did not decode to the internal type")
		}
		v1b, err := runtime.Encode(served, obj)
		must(err)
		write(stem, ".v1.json", v1b)
		back, err := runtime.Encode(storage, obj)
		must(err)
		write(stem, ".restored.json", back)
	}
	fromV1 := func(stem string, crd *v1.CustomResourceDefinition) {
		internal := &apiextensions.CustomResourceDefinition{}
		must(scheme.Convert(crd, internal, nil))
		stored, err := runtime.Encode(storage, internal)
		must(err)
		emit(stem, stored)
	}
	verbatim := func(stem string, crd *v1beta1.CustomResourceDefinition) {
		var buf bytes.Buffer
		must(plain.Encode(crd, &buf))
		emit(stem, buf.Bytes())
	}
	fromV1("widgets", widgets())
	fromV1("gadgets", gadgets())
	verbatim("oldies", oldies())
	verbatim("relics", relics())

	write("widgets", ".precise.bits", []byte(fmt.Sprintf("%016x\n", math.Float64bits(0.9007199254740993))))
	write("native", ".input.json", []byte(nativeInput))
	// What the API server does with a v1 write: decode (v1 defaults), store.
	native, err := runtime.Decode(codecs.UniversalDecoder(), []byte(nativeInput))
	must(err)
	stored, err := runtime.Encode(storage, native)
	must(err)
	emit("native", stored)
}
