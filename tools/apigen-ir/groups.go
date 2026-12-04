package main

import (
	"reflect"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	admissionregistrationv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	admissionregistrationv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	apiserverinternalv1alpha1 "k8s.io/api/apiserverinternal/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	certificatesv1beta1 "k8s.io/api/certificates/v1beta1"
	coordinationv1 "k8s.io/api/coordination/v1"
	coordinationv1alpha2 "k8s.io/api/coordination/v1alpha2"
	coordinationv1beta1 "k8s.io/api/coordination/v1beta1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	eventsv1 "k8s.io/api/events/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	lifecyclev1alpha1 "k8s.io/api/lifecycle/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	resourcev1 "k8s.io/api/resource/v1"
	resourcev1alpha3 "k8s.io/api/resource/v1alpha3"
	resourcev1beta1 "k8s.io/api/resource/v1beta1"
	resourcev1beta2 "k8s.io/api/resource/v1beta2"
	schedulingv1 "k8s.io/api/scheduling/v1"
	schedulingv1alpha3 "k8s.io/api/scheduling/v1alpha3"
	schedulingv1beta1 "k8s.io/api/scheduling/v1beta1"
	storagev1 "k8s.io/api/storage/v1"
	storagemigrationv1 "k8s.io/api/storagemigration/v1"
	storagemigrationv1beta1 "k8s.io/api/storagemigration/v1beta1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	apiregistrationv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
)

const (
	metaPkg     = "k8s.io/apimachinery/pkg/apis/meta/v1"
	resourcePkg = "k8s.io/apimachinery/pkg/api/resource"
	intstrPkg   = "k8s.io/apimachinery/pkg/util/intstr"
	runtimePkg  = "k8s.io/apimachinery/pkg/runtime"
)

// groupSpec is one built-in API group version: the Go package that owns its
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
// Dependencies come before dependents (e.g. scheduling/v1alpha3 before batch/v1,
// admissionregistration/v1 before admissionregistration/v1beta1 & v1alpha1).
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
	{"autoscaling/v2", "autoscaling_v2", "autoscaling", "v2", "k8s.io/api/autoscaling/v2", autoscalingv2.AddToScheme, "apis__autoscaling__v2_openapi.json"},
	{"coordination/v1", "coordination_v1", "coordination.k8s.io", "v1", "k8s.io/api/coordination/v1", coordinationv1.AddToScheme, "apis__coordination.k8s.io__v1_openapi.json"},
	{"coordination/v1beta1", "coordination_v1beta1", "coordination.k8s.io", "v1beta1", "k8s.io/api/coordination/v1beta1", coordinationv1beta1.AddToScheme, "apis__coordination.k8s.io__v1beta1_openapi.json"},
	{"coordination/v1alpha2", "coordination_v1alpha2", "coordination.k8s.io", "v1alpha2", "k8s.io/api/coordination/v1alpha2", coordinationv1alpha2.AddToScheme, "apis__coordination.k8s.io__v1alpha2_openapi.json"},
	{"discovery/v1", "discovery_v1", "discovery.k8s.io", "v1", "k8s.io/api/discovery/v1", discoveryv1.AddToScheme, "apis__discovery.k8s.io__v1_openapi.json"},
	{"events/v1", "events_v1", "events.k8s.io", "v1", "k8s.io/api/events/v1", eventsv1.AddToScheme, "apis__events.k8s.io__v1_openapi.json"},
	{"networking/v1", "networking_v1", "networking.k8s.io", "v1", "k8s.io/api/networking/v1", networkingv1.AddToScheme, "apis__networking.k8s.io__v1_openapi.json"},
	{"policy/v1", "policy_v1", "policy", "v1", "k8s.io/api/policy/v1", policyv1.AddToScheme, "apis__policy__v1_openapi.json"},
	{"rbac/v1", "rbac_v1", "rbac.authorization.k8s.io", "v1", "k8s.io/api/rbac/v1", rbacv1.AddToScheme, "apis__rbac.authorization.k8s.io__v1_openapi.json"},
	// Phase-2 remaining built-in Kubernetes v1.37 API groups.
	// scheduling/v1alpha3 precedes batch/v1 because JobSpec.Scheduling references it.
	{"scheduling/v1", "scheduling_v1", "scheduling.k8s.io", "v1", "k8s.io/api/scheduling/v1", schedulingv1.AddToScheme, "apis__scheduling.k8s.io__v1_openapi.json"},
	{"scheduling/v1beta1", "scheduling_v1beta1", "scheduling.k8s.io", "v1beta1", "k8s.io/api/scheduling/v1beta1", schedulingv1beta1.AddToScheme, "apis__scheduling.k8s.io__v1beta1_openapi.json"},
	{"scheduling/v1alpha3", "scheduling_v1alpha3", "scheduling.k8s.io", "v1alpha3", "k8s.io/api/scheduling/v1alpha3", schedulingv1alpha3.AddToScheme, "apis__scheduling.k8s.io__v1alpha3_openapi.json"},
	{"batch/v1", "batch_v1", "batch", "v1", "k8s.io/api/batch/v1", batchv1.AddToScheme, "apis__batch__v1_openapi.json"},
	{"storage/v1", "storage_v1", "storage.k8s.io", "v1", "k8s.io/api/storage/v1", storagev1.AddToScheme, "apis__storage.k8s.io__v1_openapi.json"},
	{"node/v1", "node_v1", "node.k8s.io", "v1", "k8s.io/api/node/v1", nodev1.AddToScheme, "apis__node.k8s.io__v1_openapi.json"},
	{"certificates/v1", "certificates_v1", "certificates.k8s.io", "v1", "k8s.io/api/certificates/v1", certificatesv1.AddToScheme, "apis__certificates.k8s.io__v1_openapi.json"},
	{"certificates/v1beta1", "certificates_v1beta1", "certificates.k8s.io", "v1beta1", "k8s.io/api/certificates/v1beta1", certificatesv1beta1.AddToScheme, "apis__certificates.k8s.io__v1beta1_openapi.json"},
	{"admissionregistration/v1", "admissionregistration_v1", "admissionregistration.k8s.io", "v1", "k8s.io/api/admissionregistration/v1", admissionregistrationv1.AddToScheme, "apis__admissionregistration.k8s.io__v1_openapi.json"},
	{"admissionregistration/v1beta1", "admissionregistration_v1beta1", "admissionregistration.k8s.io", "v1beta1", "k8s.io/api/admissionregistration/v1beta1", admissionregistrationv1beta1.AddToScheme, "apis__admissionregistration.k8s.io__v1beta1_openapi.json"},
	{"admissionregistration/v1alpha1", "admissionregistration_v1alpha1", "admissionregistration.k8s.io", "v1alpha1", "k8s.io/api/admissionregistration/v1alpha1", admissionregistrationv1alpha1.AddToScheme, "apis__admissionregistration.k8s.io__v1alpha1_openapi.json"},
	{"flowcontrol/v1", "flowcontrol_v1", "flowcontrol.apiserver.k8s.io", "v1", "k8s.io/api/flowcontrol/v1", flowcontrolv1.AddToScheme, "apis__flowcontrol.apiserver.k8s.io__v1_openapi.json"},
	{"internal/v1alpha1", "internal_v1alpha1", "internal.apiserver.k8s.io", "v1alpha1", "k8s.io/api/apiserverinternal/v1alpha1", apiserverinternalv1alpha1.AddToScheme, "apis__internal.apiserver.k8s.io__v1alpha1_openapi.json"},
	{"lifecycle/v1alpha1", "lifecycle_v1alpha1", "lifecycle.k8s.io", "v1alpha1", "k8s.io/api/lifecycle/v1alpha1", lifecyclev1alpha1.AddToScheme, "apis__lifecycle.k8s.io__v1alpha1_openapi.json"},
	{"resource/v1", "resource_v1", "resource.k8s.io", "v1", "k8s.io/api/resource/v1", resourcev1.AddToScheme, "apis__resource.k8s.io__v1_openapi.json"},
	{"resource/v1beta2", "resource_v1beta2", "resource.k8s.io", "v1beta2", "k8s.io/api/resource/v1beta2", resourcev1beta2.AddToScheme, "apis__resource.k8s.io__v1beta2_openapi.json"},
	{"resource/v1beta1", "resource_v1beta1", "resource.k8s.io", "v1beta1", "k8s.io/api/resource/v1beta1", resourcev1beta1.AddToScheme, "apis__resource.k8s.io__v1beta1_openapi.json"},
	{"resource/v1alpha3", "resource_v1alpha3", "resource.k8s.io", "v1alpha3", "k8s.io/api/resource/v1alpha3", resourcev1alpha3.AddToScheme, "apis__resource.k8s.io__v1alpha3_openapi.json"},
	{"storagemigration/v1", "storagemigration_v1", "storagemigration.k8s.io", "v1", "k8s.io/api/storagemigration/v1", storagemigrationv1.AddToScheme, "apis__storagemigration.k8s.io__v1_openapi.json"},
	{"storagemigration/v1beta1", "storagemigration_v1beta1", "storagemigration.k8s.io", "v1beta1", "k8s.io/api/storagemigration/v1beta1", storagemigrationv1beta1.AddToScheme, "apis__storagemigration.k8s.io__v1beta1_openapi.json"},
	{"apiextensions/v1", "apiextensions_v1", "apiextensions.k8s.io", "v1", "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1", apiextensionsv1.AddToScheme, "apis__apiextensions.k8s.io__v1_openapi.json"},
	{"apiregistration/v1", "apiregistration_v1", "apiregistration.k8s.io", "v1", "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1", apiregistrationv1.AddToScheme, "apis__apiregistration.k8s.io__v1_openapi.json"},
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
		{reflect.TypeOf(apiextensionsv1.JSON{}), "json", "k8s.io.apiextensions_apiserver.pkg.apis.apiextensions.v1.JSON", "arbitrary raw JSON value or null"},
		{reflect.TypeOf(runtime.Unknown{}), "unknown", "k8s.io.apimachinery.pkg.runtime.Unknown", "k8s\\0 protobuf envelope (never a field)"},
	}
}

// jsonUnionTypes registers structs whose protobuf wire representation is
// standard generated gogo fields while their JSON representation is a
// polymorphic union (apiextensions/v1 OpenAPI JSON-schema union helpers).
func jsonUnionTypes() map[reflect.Type]string {
	return map[reflect.Type]string{
		reflect.TypeOf(apiextensionsv1.JSONSchemaPropsOrBool{}):        "schema_or_bool",
		reflect.TypeOf(apiextensionsv1.JSONSchemaPropsOrArray{}):       "schema_or_array",
		reflect.TypeOf(apiextensionsv1.JSONSchemaPropsOrStringArray{}): "schema_or_string_array",
	}
}
