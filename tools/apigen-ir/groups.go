package main

import (
	"reflect"

	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	metaPkg     = "k8s.io/apimachinery/pkg/apis/meta/v1"
	resourcePkg = "k8s.io/apimachinery/pkg/api/resource"
	intstrPkg   = "k8s.io/apimachinery/pkg/util/intstr"
	runtimePkg  = "k8s.io/apimachinery/pkg/runtime"
)

// groupSpec is one Phase-1 API group version: the Go package that owns its
// types and the scheme registration that names its served kinds.
type groupSpec struct {
	key     string // IR key, e.g. "core/v1"
	file    string // IR file stem, e.g. "core_v1"
	group   string // API group ("" for the legacy core group)
	version string
	pkg     string // Go import path
	// addToScheme registers the group's kinds; nil for meta/v1 (explicit roots).
	addToScheme func(*runtime.Scheme) error
	openapi     string // upstream api/openapi-spec/v3 file holding the group's paths
}

// phase1Groups is the fixed, ordered list of generated groups. meta/v1 comes
// first so that its message ids (and NAMES) are stable across the others.
var phase1Groups = []groupSpec{
	{"meta/v1", "meta_v1", "meta.k8s.io", "v1", metaPkg, nil, ""},
	{"core/v1", "core_v1", "", "v1", "k8s.io/api/core/v1", corev1.AddToScheme, "api__v1_openapi.json"},
	{"apps/v1", "apps_v1", "apps", "v1", "k8s.io/api/apps/v1", appsv1.AddToScheme, "apis__apps__v1_openapi.json"},
	{"authentication/v1", "authentication_v1", "authentication.k8s.io", "v1", "k8s.io/api/authentication/v1", authenticationv1.AddToScheme, "apis__authentication.k8s.io__v1_openapi.json"},
	{"authorization/v1", "authorization_v1", "authorization.k8s.io", "v1", "k8s.io/api/authorization/v1", authorizationv1.AddToScheme, "apis__authorization.k8s.io__v1_openapi.json"},
	// autoscaling/v1 carries Scale, the payload of the `scale` subresource that
	// apps/v1 Deployment / ReplicaSet / StatefulSet and core/v1
	// ReplicationController advertise (and HorizontalPodAutoscaler).
	{"autoscaling/v1", "autoscaling_v1", "autoscaling", "v1", "k8s.io/api/autoscaling/v1", autoscalingv1.AddToScheme, "apis__autoscaling__v1_openapi.json"},
	{"coordination/v1", "coordination_v1", "coordination.k8s.io", "v1", "k8s.io/api/coordination/v1", coordinationv1.AddToScheme, "apis__coordination.k8s.io__v1_openapi.json"},
	{"discovery/v1", "discovery_v1", "discovery.k8s.io", "v1", "k8s.io/api/discovery/v1", discoveryv1.AddToScheme, "apis__discovery.k8s.io__v1_openapi.json"},
	{"events/v1", "events_v1", "events.k8s.io", "v1", "k8s.io/api/events/v1", eventsv1.AddToScheme, "apis__events.k8s.io__v1_openapi.json"},
	{"networking/v1", "networking_v1", "networking.k8s.io", "v1", "k8s.io/api/networking/v1", networkingv1.AddToScheme, "apis__networking.k8s.io__v1_openapi.json"},
	{"policy/v1", "policy_v1", "policy", "v1", "k8s.io/api/policy/v1", policyv1.AddToScheme, "apis__policy__v1_openapi.json"},
	{"rbac/v1", "rbac_v1", "rbac.authorization.k8s.io", "v1", "k8s.io/api/rbac/v1", rbacv1.AddToScheme, "apis__rbac.authorization.k8s.io__v1_openapi.json"},
}

// metaRoots are the meta/v1 types served by every group (status, options,
// discovery documents, watch events, tables and partial-object metadata).
func metaRoots() []reflect.Type {
	return []reflect.Type{
		reflect.TypeOf(metav1.APIGroup{}),
		reflect.TypeOf(metav1.APIGroupList{}),
		reflect.TypeOf(metav1.APIResourceList{}),
		reflect.TypeOf(metav1.APIVersions{}),
		reflect.TypeOf(metav1.ApplyOptions{}),
		reflect.TypeOf(metav1.CreateOptions{}),
		reflect.TypeOf(metav1.DeleteOptions{}),
		reflect.TypeOf(metav1.GetOptions{}),
		reflect.TypeOf(metav1.List{}),
		reflect.TypeOf(metav1.ListOptions{}),
		reflect.TypeOf(metav1.PartialObjectMetadata{}),
		reflect.TypeOf(metav1.PartialObjectMetadataList{}),
		reflect.TypeOf(metav1.PatchOptions{}),
		reflect.TypeOf(metav1.RootPaths{}),
		reflect.TypeOf(metav1.Status{}),
		reflect.TypeOf(metav1.Table{}),
		reflect.TypeOf(metav1.TableOptions{}),
		reflect.TypeOf(metav1.UpdateOptions{}),
		reflect.TypeOf(metav1.WatchEvent{}),
	}
}

// extraRoots are reflection roots beyond a group's scheme-registered kinds:
// types that no Phase-1 kind reaches but that later phases reference across
// groups, so their messages (and ids) exist before those groups land.
func extraRoots(key string) []reflect.Type {
	switch key {
	case "core/v1":
		// storage/v1 StorageClass.allowedTopologies ([]core/v1.TopologySelectorTerm).
		return []reflect.Type{
			reflect.TypeOf(corev1.TopologySelectorLabelRequirement{}),
			reflect.TypeOf(corev1.TopologySelectorTerm{}),
		}
	}
	return nil
}

// wellKnown is the explicit registry of every Go type with a hand-written
// (custom) JSON, text, CBOR or protobuf marshaler that generated code may
// reference. A reachable type with a custom marshaler that is not listed here
// aborts extraction: it must get a hand-written Rust codec first.
type wellKnown struct {
	t     reflect.Type
	kind  string // IR kind
	proto string // fully qualified protobuf message ("" = none)
	json  string // JSON wire form, for the IR docs
}

func wellKnownTypes() []wellKnown {
	return []wellKnown{
		{reflect.TypeOf(metav1.Time{}), "time", "k8s.io.apimachinery.pkg.apis.meta.v1.Time", "RFC 3339 string (seconds precision) or null"},
		{reflect.TypeOf(metav1.MicroTime{}), "micro_time", "k8s.io.apimachinery.pkg.apis.meta.v1.MicroTime", "RFC 3339 string with microseconds or null"},
		{reflect.TypeOf(metav1.Duration{}), "duration", "k8s.io.apimachinery.pkg.apis.meta.v1.Duration", "Go time.Duration string (\"1h2m3s\")"},
		{reflect.TypeOf(metav1.FieldsV1{}), "fields_v1", "k8s.io.apimachinery.pkg.apis.meta.v1.FieldsV1", "raw JSON object (compacted)"},
		{reflect.TypeOf(resource.Quantity{}), "quantity", "k8s.io.apimachinery.pkg.api.resource.Quantity", "canonical quantity string"},
		{reflect.TypeOf(intstr.IntOrString{}), "int_or_string", "k8s.io.apimachinery.pkg.util.intstr.IntOrString", "JSON number or string"},
		{reflect.TypeOf(runtime.RawExtension{}), "raw_extension", "k8s.io.apimachinery.pkg.runtime.RawExtension", "embedded raw JSON object"},
		{reflect.TypeOf(runtime.Unknown{}), "unknown", "k8s.io.apimachinery.pkg.runtime.Unknown", "k8s\\0 protobuf envelope (never a field)"},
	}
}
