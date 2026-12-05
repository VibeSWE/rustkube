package main

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// kindSpec is one served resource. Plural, scope and subresources are
// cross-checked against the upstream OpenAPI v3 paths (openapi.go); short
// names and categories come from the apiserver REST storage of v1.37
// (`kubectl api-resources`), which OpenAPI does not carry.
type kindSpec struct {
	group        string
	kind         string
	plural       string
	namespaced   bool
	list         bool // has a <Kind>List type (false for create-only reviews)
	short        []string
	categories   []string
	subresources []string
}

var (
	all    = []string{"all"}
	apiExt = []string{"api-extensions"}
)

var curatedKinds = []kindSpec{
	// core/v1 (pkg/registry/core/*/storage).
	{"core/v1", "Binding", "bindings", true, false, nil, nil, nil},
	{"core/v1", "ComponentStatus", "componentstatuses", false, true, []string{"cs"}, nil, nil},
	{"core/v1", "ConfigMap", "configmaps", true, true, []string{"cm"}, nil, nil},
	{"core/v1", "Endpoints", "endpoints", true, true, []string{"ep"}, nil, nil},
	{"core/v1", "Event", "events", true, true, []string{"ev"}, nil, nil},
	{"core/v1", "LimitRange", "limitranges", true, true, []string{"limits"}, nil, nil},
	{"core/v1", "Namespace", "namespaces", false, true, []string{"ns"}, nil, []string{"finalize", "status"}},
	{"core/v1", "Node", "nodes", false, true, []string{"no"}, nil, []string{"proxy", "status"}},
	{"core/v1", "PersistentVolume", "persistentvolumes", false, true, []string{"pv"}, nil, []string{"status"}},
	{"core/v1", "PersistentVolumeClaim", "persistentvolumeclaims", true, true, []string{"pvc"}, nil, []string{"status"}},
	{"core/v1", "Pod", "pods", true, true, []string{"po"}, all, []string{"attach", "binding", "ephemeralcontainers", "eviction", "exec", "log", "portforward", "proxy", "resize", "status"}},
	{"core/v1", "PodTemplate", "podtemplates", true, true, nil, nil, nil},
	{"core/v1", "ReplicationController", "replicationcontrollers", true, true, []string{"rc"}, all, []string{"scale", "status"}},
	{"core/v1", "ResourceQuota", "resourcequotas", true, true, []string{"quota"}, nil, []string{"status"}},
	{"core/v1", "Secret", "secrets", true, true, nil, nil, nil},
	{"core/v1", "Service", "services", true, true, []string{"svc"}, all, []string{"proxy", "status"}},
	{"core/v1", "ServiceAccount", "serviceaccounts", true, true, []string{"sa"}, nil, []string{"token"}},
	// apps/v1.
	{"apps/v1", "ControllerRevision", "controllerrevisions", true, true, nil, nil, nil},
	{"apps/v1", "DaemonSet", "daemonsets", true, true, []string{"ds"}, all, []string{"status"}},
	{"apps/v1", "Deployment", "deployments", true, true, []string{"deploy"}, all, []string{"scale", "status"}},
	{"apps/v1", "ReplicaSet", "replicasets", true, true, []string{"rs"}, all, []string{"scale", "status"}},
	{"apps/v1", "StatefulSet", "statefulsets", true, true, []string{"sts"}, all, []string{"scale", "status"}},
	// authentication.k8s.io/v1 (create-only).
	{"authentication/v1", "SelfSubjectReview", "selfsubjectreviews", false, false, nil, nil, nil},
	{"authentication/v1", "TokenReview", "tokenreviews", false, false, nil, nil, nil},
	// authorization.k8s.io/v1 (create-only).
	{"authorization/v1", "LocalSubjectAccessReview", "localsubjectaccessreviews", true, false, nil, nil, nil},
	{"authorization/v1", "SelfSubjectAccessReview", "selfsubjectaccessreviews", false, false, nil, nil, nil},
	{"authorization/v1", "SelfSubjectRulesReview", "selfsubjectrulesreviews", false, false, nil, nil, nil},
	{"authorization/v1", "SubjectAccessReview", "subjectaccessreviews", false, false, nil, nil, nil},
	// autoscaling/v1 (Scale is the `scale` subresource payload, not a resource).
	{"autoscaling/v1", "HorizontalPodAutoscaler", "horizontalpodautoscalers", true, true, []string{"hpa"}, all, []string{"status"}},
	// autoscaling/v2.
	{"autoscaling/v2", "HorizontalPodAutoscaler", "horizontalpodautoscalers", true, true, []string{"hpa"}, all, []string{"status"}},
	// coordination.k8s.io/v1.
	{"coordination/v1", "Lease", "leases", true, true, nil, nil, nil},
	// coordination.k8s.io/v1beta1.
	{"coordination/v1beta1", "LeaseCandidate", "leasecandidates", true, true, nil, nil, nil},
	// coordination.k8s.io/v1alpha2.
	{"coordination/v1alpha2", "LeaseCandidate", "leasecandidates", true, true, nil, nil, nil},
	// discovery.k8s.io/v1.
	{"discovery/v1", "EndpointSlice", "endpointslices", true, true, nil, nil, nil},
	// events.k8s.io/v1.
	{"events/v1", "Event", "events", true, true, []string{"ev"}, nil, nil},
	// networking.k8s.io/v1.
	{"networking/v1", "IPAddress", "ipaddresses", false, true, []string{"ip"}, nil, nil},
	{"networking/v1", "Ingress", "ingresses", true, true, []string{"ing"}, nil, []string{"status"}},
	{"networking/v1", "IngressClass", "ingressclasses", false, true, nil, nil, nil},
	{"networking/v1", "NetworkPolicy", "networkpolicies", true, true, []string{"netpol"}, nil, nil},
	{"networking/v1", "ServiceCIDR", "servicecidrs", false, true, nil, nil, []string{"status"}},
	// policy/v1.
	{"policy/v1", "PodDisruptionBudget", "poddisruptionbudgets", true, true, []string{"pdb"}, nil, []string{"status"}},
	// rbac.authorization.k8s.io/v1.
	{"rbac/v1", "ClusterRole", "clusterroles", false, true, nil, nil, nil},
	{"rbac/v1", "ClusterRoleBinding", "clusterrolebindings", false, true, nil, nil, nil},
	{"rbac/v1", "Role", "roles", true, true, nil, nil, nil},
	{"rbac/v1", "RoleBinding", "rolebindings", true, true, nil, nil, nil},
	// scheduling.k8s.io/v1.
	{"scheduling/v1", "PriorityClass", "priorityclasses", false, true, []string{"pc"}, nil, nil},
	// scheduling.k8s.io/v1beta1.
	{"scheduling/v1beta1", "PodGroup", "podgroups", true, true, nil, nil, []string{"status"}},
	{"scheduling/v1beta1", "Workload", "workloads", true, true, nil, nil, nil},
	// scheduling.k8s.io/v1alpha3.
	{"scheduling/v1alpha3", "CompositePodGroup", "compositepodgroups", true, true, nil, nil, []string{"status"}},
	{"scheduling/v1alpha3", "PodGroup", "podgroups", true, true, nil, nil, []string{"status"}},
	{"scheduling/v1alpha3", "Workload", "workloads", true, true, nil, nil, nil},
	// batch/v1.
	{"batch/v1", "CronJob", "cronjobs", true, true, []string{"cj"}, all, []string{"status"}},
	{"batch/v1", "Job", "jobs", true, true, nil, all, []string{"status"}},
	// storage.k8s.io/v1.
	{"storage/v1", "CSIDriver", "csidrivers", false, true, nil, nil, nil},
	{"storage/v1", "CSINode", "csinodes", false, true, nil, nil, []string{"status"}},
	{"storage/v1", "CSIStorageCapacity", "csistoragecapacities", true, true, nil, nil, nil},
	{"storage/v1", "StorageClass", "storageclasses", false, true, []string{"sc"}, nil, nil},
	{"storage/v1", "VolumeAttachment", "volumeattachments", false, true, nil, nil, []string{"status"}},
	{"storage/v1", "VolumeAttributesClass", "volumeattributesclasses", false, true, []string{"vac"}, nil, nil},
	// node.k8s.io/v1.
	{"node/v1", "RuntimeClass", "runtimeclasses", false, true, nil, nil, nil},
	// certificates.k8s.io/v1.
	{"certificates/v1", "CertificateSigningRequest", "certificatesigningrequests", false, true, []string{"csr"}, nil, []string{"approval", "status"}},
	{"certificates/v1", "ClusterTrustBundle", "clustertrustbundles", false, true, nil, nil, nil},
	{"certificates/v1", "PodCertificateRequest", "podcertificaterequests", true, true, nil, nil, []string{"status"}},
	// certificates.k8s.io/v1beta1.
	{"certificates/v1beta1", "ClusterTrustBundle", "clustertrustbundles", false, true, nil, nil, nil},
	{"certificates/v1beta1", "PodCertificateRequest", "podcertificaterequests", true, true, nil, nil, []string{"status"}},
	// admissionregistration.k8s.io/v1.
	{"admissionregistration/v1", "MutatingAdmissionPolicy", "mutatingadmissionpolicies", false, true, nil, apiExt, nil},
	{"admissionregistration/v1", "MutatingAdmissionPolicyBinding", "mutatingadmissionpolicybindings", false, true, nil, apiExt, nil},
	{"admissionregistration/v1", "MutatingWebhookConfiguration", "mutatingwebhookconfigurations", false, true, nil, apiExt, nil},
	{"admissionregistration/v1", "ValidatingAdmissionPolicy", "validatingadmissionpolicies", false, true, nil, apiExt, []string{"status"}},
	{"admissionregistration/v1", "ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings", false, true, nil, apiExt, nil},
	{"admissionregistration/v1", "ValidatingWebhookConfiguration", "validatingwebhookconfigurations", false, true, nil, apiExt, nil},
	// admissionregistration.k8s.io/v1beta1.
	{"admissionregistration/v1beta1", "MutatingAdmissionPolicy", "mutatingadmissionpolicies", false, true, nil, apiExt, nil},
	{"admissionregistration/v1beta1", "MutatingAdmissionPolicyBinding", "mutatingadmissionpolicybindings", false, true, nil, apiExt, nil},
	// admissionregistration.k8s.io/v1alpha1.
	{"admissionregistration/v1alpha1", "MutatingAdmissionPolicy", "mutatingadmissionpolicies", false, true, nil, apiExt, nil},
	{"admissionregistration/v1alpha1", "MutatingAdmissionPolicyBinding", "mutatingadmissionpolicybindings", false, true, nil, apiExt, nil},
	// flowcontrol.apiserver.k8s.io/v1.
	{"flowcontrol/v1", "FlowSchema", "flowschemas", false, true, nil, nil, []string{"status"}},
	{"flowcontrol/v1", "PriorityLevelConfiguration", "prioritylevelconfigurations", false, true, nil, nil, []string{"status"}},
	// internal.apiserver.k8s.io/v1alpha1.
	{"internal/v1alpha1", "StorageVersion", "storageversions", false, true, nil, nil, []string{"status"}},
	// lifecycle.k8s.io/v1alpha1.
	{"lifecycle/v1alpha1", "Eviction", "evictions", true, true, nil, nil, []string{"status"}},
	{"lifecycle/v1alpha1", "EvictionRequest", "evictionrequests", true, true, nil, nil, []string{"status"}},
	// resource.k8s.io/v1.
	{"resource/v1", "DeviceClass", "deviceclasses", false, true, nil, nil, nil},
	{"resource/v1", "DeviceTaintRule", "devicetaintrules", false, true, nil, nil, []string{"status"}},
	{"resource/v1", "ResourceClaim", "resourceclaims", true, true, nil, nil, []string{"status"}},
	{"resource/v1", "ResourceClaimTemplate", "resourceclaimtemplates", true, true, nil, nil, nil},
	{"resource/v1", "ResourceSlice", "resourceslices", false, true, nil, nil, nil},
	// resource.k8s.io/v1beta2.
	{"resource/v1beta2", "DeviceClass", "deviceclasses", false, true, nil, nil, nil},
	{"resource/v1beta2", "DeviceTaintRule", "devicetaintrules", false, true, nil, nil, []string{"status"}},
	{"resource/v1beta2", "ResourceClaim", "resourceclaims", true, true, nil, nil, []string{"status"}},
	{"resource/v1beta2", "ResourceClaimTemplate", "resourceclaimtemplates", true, true, nil, nil, nil},
	{"resource/v1beta2", "ResourceSlice", "resourceslices", false, true, nil, nil, nil},
	// resource.k8s.io/v1beta1.
	{"resource/v1beta1", "DeviceClass", "deviceclasses", false, true, nil, nil, nil},
	{"resource/v1beta1", "ResourceClaim", "resourceclaims", true, true, nil, nil, []string{"status"}},
	{"resource/v1beta1", "ResourceClaimTemplate", "resourceclaimtemplates", true, true, nil, nil, nil},
	{"resource/v1beta1", "ResourceSlice", "resourceslices", false, true, nil, nil, nil},
	// resource.k8s.io/v1alpha3.
	{"resource/v1alpha3", "DeviceTaintRule", "devicetaintrules", false, true, nil, nil, []string{"status"}},
	{"resource/v1alpha3", "ResourcePoolStatusRequest", "resourcepoolstatusrequests", false, true, nil, nil, []string{"status"}},
	// storagemigration.k8s.io/v1.
	{"storagemigration/v1", "StorageVersionMigration", "storageversionmigrations", false, true, nil, nil, []string{"status"}},
	// storagemigration.k8s.io/v1beta1.
	{"storagemigration/v1beta1", "StorageVersionMigration", "storageversionmigrations", false, true, nil, nil, []string{"status"}},
	// apiextensions.k8s.io/v1.
	{"apiextensions/v1", "CustomResourceDefinition", "customresourcedefinitions", false, true, []string{"crd", "crds"}, apiExt, []string{"status"}},
	// apiregistration.k8s.io/v1.
	{"apiregistration/v1", "APIService", "apiservices", false, true, nil, apiExt, []string{"status"}},
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// buildKinds turns curatedKinds into KindEntry rows, checking each kind (and
// its list kind) is registered in the group's scheme and is a top-level object.
func (x *extractor) buildKinds() error {
	for _, k := range curatedKinds {
		g := x.byKey[k.group]
		if g == nil {
			return fmt.Errorf("kind %s: unknown group %s", k.kind, k.group)
		}
		t := g.known[k.kind]
		if t == nil {
			return fmt.Errorf("kind %s/%s is not registered in the scheme", k.group, k.kind)
		}
		m := x.msgs[t]
		if m == nil || !m.ir.Object {
			return fmt.Errorf("kind %s/%s is not a top-level object", k.group, k.kind)
		}
		e := irKind{
			Kind: k.kind, Msg: msgRef(t, g), Plural: k.plural, Singular: strings.ToLower(k.kind),
			Namespaced: k.namespaced, ShortNames: nonNil(k.short), Categories: nonNil(k.categories),
			Subresources: nonNil(slices.Clone(k.subresources)),
		}
		sort.Strings(e.ShortNames)
		sort.Strings(e.Subresources)
		if k.list {
			lt := g.known[k.kind+"List"]
			if lt == nil || x.msgs[lt] == nil || !x.msgs[lt].ir.Object {
				return fmt.Errorf("kind %s/%s: no %sList object registered", k.group, k.kind, k.kind)
			}
			e.ListKind = k.kind + "List"
			e.ListMsg = msgRef(lt, g)
		} else if g.known[k.kind+"List"] != nil {
			return fmt.Errorf("kind %s/%s: scheme registers %sList but the curated entry has no list", k.group, k.kind, k.kind)
		}
		g.kinds = append(g.kinds, e)
	}
	for _, g := range x.groups {
		sort.Slice(g.kinds, func(i, j int) bool { return g.kinds[i].Plural < g.kinds[j].Plural })
	}
	return nil
}

var gateTermRe = regexp.MustCompile(`^!?[A-Z][A-Za-z0-9]*$`)

// checkGate validates a feature-gate condition: a comma-separated conjunction
// of gate names, each optionally negated with `!` ("A,!B" = A enabled and B
// disabled). Empty means unconditional.
func checkGate(gate string) error {
	if gate == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, t := range strings.Split(gate, ",") {
		if !gateTermRe.MatchString(t) {
			return fmt.Errorf("feature-gate condition %q: bad term %q (want Name or !Name)", gate, t)
		}
		name := strings.TrimPrefix(t, "!")
		if seen[name] {
			return fmt.Errorf("feature-gate condition %q names %s twice", gate, name)
		}
		seen[name] = true
	}
	return nil
}

// defaultSpec ports one effect of an upstream `SetDefaults_*` function
// (kubernetes v1.37.3, pkg/apis/<group>/v1/defaults.go). Literal effects are
// emitted as data; conditional or derived effects are `computed` with a stable
// rule name that the hand-written defaulting stage implements.
type defaultSpec struct {
	group string // group owning the SetDefaults function
	fn    string
	root  string // "" = every occurrence of msg
	msg   string // "<group key>.<Name>"
	field string // JSON name, or Go name of an inline field
	op    string
	value string
	rule  string
	gate  string
}

const (
	core = "core/v1."
	apps = "apps/v1."
)

var curatedDefaults = []defaultSpec{
	// core/v1.
	{"core/v1", "SetDefaults_ResourceList", "", "*ResourceList", "", "computed", "", "resourceList.roundUpMilli", ""},
	{"core/v1", "SetDefaults_ReplicationController", core + "ReplicationController", core + "ReplicationControllerSpec", "selector", "computed", "", "replicationController.selectorFromTemplateLabels", ""},
	{"core/v1", "SetDefaults_ReplicationController", core + "ReplicationController", "meta/v1.ObjectMeta", "labels", "computed", "", "replicationController.labelsFromTemplateLabels", ""},
	{"core/v1", "SetDefaults_Volume", "", core + "Volume", "VolumeSource", "computed", "", "volume.emptyDirWhenNoSource", ""},
	{"core/v1", "SetDefaults_Volume", "", core + "ImageVolumeSource", "pullPolicy", "computed", "", "imagePullPolicyFromTag", "ImageVolume"},
	{"core/v1", "SetDefaults_Container", "", core + "Container", "imagePullPolicy", "computed", "", "imagePullPolicyFromTag", ""},
	{"core/v1", "SetDefaults_Container", "", core + "Container", "terminationMessagePath", "set_if_empty", `"/dev/termination-log"`, "", ""},
	{"core/v1", "SetDefaults_Container", "", core + "Container", "terminationMessagePolicy", "set_if_empty", `"File"`, "", ""},
	{"core/v1", "SetDefaults_EphemeralContainer", "", core + "EphemeralContainerCommon", "imagePullPolicy", "computed", "", "imagePullPolicyFromTag", ""},
	{"core/v1", "SetDefaults_EphemeralContainer", "", core + "EphemeralContainerCommon", "terminationMessagePath", "set_if_empty", `"/dev/termination-log"`, "", ""},
	{"core/v1", "SetDefaults_EphemeralContainer", "", core + "EphemeralContainerCommon", "terminationMessagePolicy", "set_if_empty", `"File"`, "", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "sessionAffinity", "set_if_empty", `"None"`, "", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "sessionAffinityConfig", "computed", "", "service.sessionAffinityConfig", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "type", "set_if_empty", `"ClusterIP"`, "", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServicePort", "protocol", "set_if_empty", `"TCP"`, "", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServicePort", "targetPort", "computed", "", "servicePort.targetPortFromPort", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "externalTrafficPolicy", "computed", `"Cluster"`, "service.externalTrafficPolicyWhenExternallyAccessible", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "internalTrafficPolicy", "computed", `"Cluster"`, "service.internalTrafficPolicyForClusterIPNodePortLB", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "ServiceSpec", "allocateLoadBalancerNodePorts", "computed", "true", "service.allocateNodePortsForLoadBalancer", ""},
	{"core/v1", "SetDefaults_Service", core + "Service", core + "LoadBalancerIngress", "ipMode", "computed", `"VIP"`, "service.loadBalancerIngressIPMode", ""},
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "PodSpec", "terminationGracePeriodSeconds", "computed", "1", "pod.clampNegativeGracePeriod", ""},
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "ResourceRequirements", "requests", "computed", "", "pod.containerRequestsFromLimits", ""},
	// defaults.go:203: `PodLevelResources && !PodLevelResourcesFixDefaulting`.
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "PodSpec", "resources", "computed", "", "pod.podLevelResources", "PodLevelResources,!PodLevelResourcesFixDefaulting"},
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "PodSpec", "enableServiceLinks", "set_if_nil", "true", "", ""},
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "ContainerPort", "hostPort", "computed", "", "pod.hostNetworkHostPort", ""},
	{"core/v1", "SetDefaults_Pod", core + "Pod", core + "HTTPGetAction", "protocol", "computed", `"HTTP1"`, "pod.httpProbeProtocol", "H2CContainerProbe"},
	{"core/v1", "SetDefaults_PodStatus", "", core + "PodStatus", "podIPs", "computed", "", "podStatus.syncPodIPs", ""},
	{"core/v1", "SetDefaults_PodStatus", "", core + "PodStatus", "podIP", "computed", "", "podStatus.syncPodIPs", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "serviceAccountName", "computed", "", "podSpec.serviceAccountNameSync", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "serviceAccount", "computed", "", "podSpec.serviceAccountNameSync", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "dnsPolicy", "set_if_empty", `"ClusterFirst"`, "", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "restartPolicy", "set_if_empty", `"Always"`, "", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "securityContext", "allocate_if_nil", "{}", "", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "terminationGracePeriodSeconds", "set_if_nil", "30", "", ""},
	{"core/v1", "SetDefaults_PodSpec", "", core + "PodSpec", "schedulerName", "set_if_empty", `"default-scheduler"`, "", ""},
	{"core/v1", "SetDefaults_Probe", "", core + "Probe", "timeoutSeconds", "set_if_empty", "1", "", ""},
	{"core/v1", "SetDefaults_Probe", "", core + "Probe", "periodSeconds", "set_if_empty", "10", "", ""},
	{"core/v1", "SetDefaults_Probe", "", core + "Probe", "successThreshold", "set_if_empty", "1", "", ""},
	{"core/v1", "SetDefaults_Probe", "", core + "Probe", "failureThreshold", "set_if_empty", "3", "", ""},
	{"core/v1", "SetDefaults_SecretVolumeSource", "", core + "SecretVolumeSource", "defaultMode", "set_if_nil", "420", "", ""},
	{"core/v1", "SetDefaults_ConfigMapVolumeSource", "", core + "ConfigMapVolumeSource", "defaultMode", "set_if_nil", "420", "", ""},
	{"core/v1", "SetDefaults_DownwardAPIVolumeSource", "", core + "DownwardAPIVolumeSource", "defaultMode", "set_if_nil", "420", "", ""},
	{"core/v1", "SetDefaults_Secret", "", core + "Secret", "type", "set_if_empty", `"Opaque"`, "", ""},
	{"core/v1", "SetDefaults_ProjectedVolumeSource", "", core + "ProjectedVolumeSource", "defaultMode", "set_if_nil", "420", "", ""},
	{"core/v1", "SetDefaults_ServiceAccountTokenProjection", "", core + "ServiceAccountTokenProjection", "expirationSeconds", "set_if_nil", "3600", "", ""},
	{"core/v1", "SetDefaults_PersistentVolume", core + "PersistentVolume", core + "PersistentVolumeStatus", "phase", "set_if_empty", `"Pending"`, "", ""},
	{"core/v1", "SetDefaults_PersistentVolume", core + "PersistentVolume", core + "PersistentVolumeSpec", "persistentVolumeReclaimPolicy", "set_if_empty", `"Retain"`, "", ""},
	{"core/v1", "SetDefaults_PersistentVolume", core + "PersistentVolume", core + "PersistentVolumeSpec", "volumeMode", "set_if_nil", `"Filesystem"`, "", ""},
	{"core/v1", "SetDefaults_PersistentVolumeClaim", core + "PersistentVolumeClaim", core + "PersistentVolumeClaimStatus", "phase", "set_if_empty", `"Pending"`, "", ""},
	{"core/v1", "SetDefaults_PersistentVolumeClaimSpec", "", core + "PersistentVolumeClaimSpec", "volumeMode", "set_if_nil", `"Filesystem"`, "", ""},
	{"core/v1", "SetDefaults_Endpoints", core + "Endpoints", core + "EndpointPort", "protocol", "set_if_empty", `"TCP"`, "", ""},
	{"core/v1", "SetDefaults_HTTPGetAction", "", core + "HTTPGetAction", "path", "set_if_empty", `"/"`, "", ""},
	{"core/v1", "SetDefaults_HTTPGetAction", "", core + "HTTPGetAction", "scheme", "set_if_empty", `"HTTP"`, "", ""},
	{"core/v1", "SetDefaults_Namespace", core + "Namespace", "meta/v1.ObjectMeta", "labels", "computed", "", "namespace.metadataNameLabel", ""},
	{"core/v1", "SetDefaults_NamespaceStatus", "", core + "NamespaceStatus", "phase", "set_if_empty", `"Active"`, "", ""},
	{"core/v1", "SetDefaults_NodeStatus", "", core + "NodeStatus", "allocatable", "computed", "", "nodeStatus.allocatableFromCapacity", ""},
	{"core/v1", "SetDefaults_ObjectFieldSelector", "", core + "ObjectFieldSelector", "apiVersion", "set_if_empty", `"v1"`, "", ""},
	{"core/v1", "SetDefaults_LimitRangeItem", "", core + "LimitRangeItem", "default", "computed", "", "limitRangeItem.containerDefaultsFromMax", ""},
	{"core/v1", "SetDefaults_LimitRangeItem", "", core + "LimitRangeItem", "defaultRequest", "computed", "", "limitRangeItem.containerDefaultRequestFromDefaultOrMin", ""},
	{"core/v1", "SetDefaults_ConfigMap", "", core + "ConfigMap", "data", "allocate_if_nil", "{}", "", ""},
	{"core/v1", "SetDefaults_HostPathVolumeSource", "", core + "HostPathVolumeSource", "type", "set_if_nil", `""`, "", ""},
	{"core/v1", "SetDefaults_PodLogOptions", "", core + "PodLogOptions", "stream", "computed", `"All"`, "podLogOptions.stream", "PodLogsQuerySplitStreams"},
	// apps/v1.
	{"apps/v1", "SetDefaults_Deployment", "", apps + "DeploymentSpec", "replicas", "set_if_nil", "1", "", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "DeploymentStrategy", "type", "set_if_empty", `"RollingUpdate"`, "", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "DeploymentStrategy", "rollingUpdate", "computed", "{}", "deployment.allocateRollingUpdate", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "RollingUpdateDeployment", "maxUnavailable", "set_if_nil", `"25%"`, "", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "RollingUpdateDeployment", "maxSurge", "set_if_nil", `"25%"`, "", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "DeploymentSpec", "revisionHistoryLimit", "set_if_nil", "10", "", ""},
	{"apps/v1", "SetDefaults_Deployment", "", apps + "DeploymentSpec", "progressDeadlineSeconds", "set_if_nil", "600", "", ""},
	{"apps/v1", "SetDefaults_DaemonSet", "", apps + "DaemonSetUpdateStrategy", "type", "set_if_empty", `"RollingUpdate"`, "", ""},
	{"apps/v1", "SetDefaults_DaemonSet", "", apps + "DaemonSetUpdateStrategy", "rollingUpdate", "computed", "{}", "daemonSet.allocateRollingUpdate", ""},
	{"apps/v1", "SetDefaults_DaemonSet", "", apps + "RollingUpdateDaemonSet", "maxUnavailable", "set_if_nil", "1", "", ""},
	{"apps/v1", "SetDefaults_DaemonSet", "", apps + "RollingUpdateDaemonSet", "maxSurge", "set_if_nil", "0", "", ""},
	{"apps/v1", "SetDefaults_DaemonSet", "", apps + "DaemonSetSpec", "revisionHistoryLimit", "set_if_nil", "10", "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetSpec", "podManagementPolicy", "set_if_empty", `"OrderedReady"`, "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetUpdateStrategy", "type", "set_if_empty", `"RollingUpdate"`, "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetUpdateStrategy", "rollingUpdate", "computed", "{}", "statefulSet.allocateRollingUpdateWhenTypeDefaulted", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "RollingUpdateStatefulSetStrategy", "partition", "set_if_nil", "0", "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "RollingUpdateStatefulSetStrategy", "maxUnavailable", "computed", "1", "statefulSet.maxUnavailable", "MaxUnavailableStatefulSet"},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetSpec", "persistentVolumeClaimRetentionPolicy", "allocate_if_nil", "{}", "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetPersistentVolumeClaimRetentionPolicy", "whenDeleted", "set_if_empty", `"Retain"`, "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetPersistentVolumeClaimRetentionPolicy", "whenScaled", "set_if_empty", `"Retain"`, "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetSpec", "replicas", "set_if_nil", "1", "", ""},
	{"apps/v1", "SetDefaults_StatefulSet", "", apps + "StatefulSetSpec", "revisionHistoryLimit", "set_if_nil", "10", "", ""},
	{"apps/v1", "SetDefaults_ReplicaSet", "", apps + "ReplicaSetSpec", "replicas", "set_if_nil", "1", "", ""},
	// autoscaling/v1.
	{"autoscaling/v1", "SetDefaults_HorizontalPodAutoscaler", "", "autoscaling/v1.HorizontalPodAutoscalerSpec", "minReplicas", "set_if_nil", "1", "", ""},
	// authentication.k8s.io/v1.
	{"authentication/v1", "SetDefaults_TokenRequestSpec", "", "authentication/v1.TokenRequestSpec", "expirationSeconds", "set_if_nil", "3600", "", ""},
	// discovery.k8s.io/v1.
	{"discovery/v1", "SetDefaults_EndpointPort", "", "discovery/v1.EndpointPort", "name", "set_if_nil", `""`, "", ""},
	{"discovery/v1", "SetDefaults_EndpointPort", "", "discovery/v1.EndpointPort", "protocol", "set_if_nil", `"TCP"`, "", ""},
	// networking.k8s.io/v1.
	{"networking/v1", "SetDefaults_NetworkPolicyPort", "", "networking/v1.NetworkPolicyPort", "protocol", "set_if_nil", `"TCP"`, "", ""},
	{"networking/v1", "SetDefaults_NetworkPolicy", "", "networking/v1.NetworkPolicySpec", "policyTypes", "computed", "", "networkPolicy.policyTypesFromRules", ""},
	{"networking/v1", "SetDefaults_IngressClass", "", "networking/v1.IngressClassParametersReference", "scope", "set_if_nil", `"Cluster"`, "", ""},
	// rbac.authorization.k8s.io/v1.
	{"rbac/v1", "SetDefaults_ClusterRoleBinding", "rbac/v1.ClusterRoleBinding", "rbac/v1.RoleRef", "apiGroup", "set_if_empty", `"rbac.authorization.k8s.io"`, "", ""},
	{"rbac/v1", "SetDefaults_RoleBinding", "rbac/v1.RoleBinding", "rbac/v1.RoleRef", "apiGroup", "set_if_empty", `"rbac.authorization.k8s.io"`, "", ""},
	{"rbac/v1", "SetDefaults_Subject", "", "rbac/v1.Subject", "apiGroup", "computed", "", "rbacSubject.apiGroupFromKind", ""},
	// autoscaling/v2.
	{"autoscaling/v2", "SetDefaults_HorizontalPodAutoscaler", "", "autoscaling/v2.HorizontalPodAutoscalerSpec", "minReplicas", "set_if_nil", "1", "", ""},
	{"autoscaling/v2", "SetDefaults_HorizontalPodAutoscaler", "", "autoscaling/v2.HorizontalPodAutoscalerSpec", "metrics", "computed", "", "hpaV2.defaultCpuUtilization", ""},
	{"autoscaling/v2", "SetDefaults_HorizontalPodAutoscalerBehavior", "", "autoscaling/v2.HorizontalPodAutoscalerBehavior", "scaleUp", "computed", "", "hpaV2.scaleUpRules", ""},
	{"autoscaling/v2", "SetDefaults_HorizontalPodAutoscalerBehavior", "", "autoscaling/v2.HorizontalPodAutoscalerBehavior", "scaleDown", "computed", "", "hpaV2.scaleDownRules", ""},
	// scheduling.k8s.io/v1.
	{"scheduling/v1", "SetDefaults_PriorityClass", "", "scheduling/v1.PriorityClass", "preemptionPolicy", "set_if_nil", `"PreemptLowerPriority"`, "", ""},
	// scheduling.k8s.io/v1beta1.
	{"scheduling/v1beta1", "SetDefaults_PriorityClass", "", "scheduling/v1beta1.PriorityClass", "preemptionPolicy", "set_if_nil", `"PreemptLowerPriority"`, "", ""},
	{"scheduling/v1beta1", "SetDefaults_PodGroup", "", "scheduling/v1beta1.PodGroupSpec", "preemptionPolicy", "set_if_nil", `"PreemptLowerPriority"`, "", "PodGroupPreemptionPolicy"},
	// scheduling.k8s.io/v1alpha3.
	{"scheduling/v1alpha3", "SetDefaults_PodGroup", "", "scheduling/v1alpha3.PodGroupSpec", "preemptionPolicy", "set_if_nil", `"PreemptLowerPriority"`, "", "PodGroupPreemptionPolicy"},
	{"scheduling/v1alpha3", "SetDefaults_CompositePodGroup", "", "scheduling/v1alpha3.CompositePodGroupSpec", "preemptionPolicy", "set_if_nil", `"PreemptLowerPriority"`, "", "PodGroupPreemptionPolicy"},
	// batch/v1.
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "completions", "computed", "1", "job.completionsWhenBothNil", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "parallelism", "set_if_nil", "1", "", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "backoffLimit", "computed", "6", "job.backoffLimit", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "meta/v1.ObjectMeta", "labels", "computed", "", "job.labelsFromTemplateLabels", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "completionMode", "set_if_nil", `"NonIndexed"`, "", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "suspend", "set_if_nil", "false", "", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "podReplacementPolicy", "computed", `"TerminatingOrFailed"`, "job.podReplacementPolicy", ""},
	{"batch/v1", "SetDefaults_Job", "batch/v1.Job", "batch/v1.JobSpec", "manualSelector", "set_if_nil", "false", "", ""},
	{"batch/v1", "SetDefaults_CronJob", "batch/v1.CronJob", "batch/v1.CronJobSpec", "concurrencyPolicy", "set_if_empty", `"Allow"`, "", ""},
	{"batch/v1", "SetDefaults_CronJob", "batch/v1.CronJob", "batch/v1.CronJobSpec", "suspend", "set_if_nil", "false", "", ""},
	{"batch/v1", "SetDefaults_CronJob", "batch/v1.CronJob", "batch/v1.CronJobSpec", "successfulJobsHistoryLimit", "set_if_nil", "3", "", ""},
	{"batch/v1", "SetDefaults_CronJob", "batch/v1.CronJob", "batch/v1.CronJobSpec", "failedJobsHistoryLimit", "set_if_nil", "1", "", ""},
	{"batch/v1", "SetDefaults_PodFailurePolicyOnPodConditionsPattern", "", "batch/v1.PodFailurePolicyOnPodConditionsPattern", "status", "set_if_empty", `"True"`, "", ""},
	// storage.k8s.io/v1.
	{"storage/v1", "SetDefaults_StorageClass", "", "storage/v1.StorageClass", "reclaimPolicy", "set_if_nil", `"Delete"`, "", ""},
	{"storage/v1", "SetDefaults_StorageClass", "", "storage/v1.StorageClass", "volumeBindingMode", "set_if_nil", `"Immediate"`, "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "attachRequired", "set_if_nil", "true", "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "podInfoOnMount", "set_if_nil", "false", "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "storageCapacity", "set_if_nil", "false", "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "fsGroupPolicy", "set_if_nil", `"ReadWriteOnceWithFSType"`, "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "volumeLifecycleModes", "computed", `["Persistent"]`, "csiDriver.defaultVolumeLifecycleModes", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "requiresRepublish", "set_if_nil", "false", "", ""},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "seLinuxMount", "set_if_nil", "false", "", "SELinuxMountReadWriteOncePod"},
	{"storage/v1", "SetDefaults_CSIDriver", "", "storage/v1.CSIDriverSpec", "preventPodSchedulingIfMissing", "set_if_nil", "false", "", "VolumeLimitScaling"},
	// admissionregistration.k8s.io/v1.
	{"admissionregistration/v1", "SetDefaults_ValidatingWebhook", "", "admissionregistration/v1.ValidatingWebhook", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_ValidatingWebhook", "", "admissionregistration/v1.ValidatingWebhook", "matchPolicy", "set_if_nil", `"Equivalent"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_ValidatingWebhook", "", "admissionregistration/v1.ValidatingWebhook", "namespaceSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_ValidatingWebhook", "", "admissionregistration/v1.ValidatingWebhook", "objectSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_ValidatingWebhook", "", "admissionregistration/v1.ValidatingWebhook", "timeoutSeconds", "set_if_nil", "10", "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "matchPolicy", "set_if_nil", `"Equivalent"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "namespaceSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "objectSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "timeoutSeconds", "set_if_nil", "10", "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingWebhook", "", "admissionregistration/v1.MutatingWebhook", "reinvocationPolicy", "set_if_nil", `"Never"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_Rule", "", "admissionregistration/v1.Rule", "scope", "set_if_nil", `"*"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_ServiceReference", "", "admissionregistration/v1.ServiceReference", "port", "set_if_nil", "443", "", ""},
	{"admissionregistration/v1", "SetDefaults_ValidatingAdmissionPolicySpec", "", "admissionregistration/v1.ValidatingAdmissionPolicySpec", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_MatchResources", "", "admissionregistration/v1.MatchResources", "matchPolicy", "set_if_nil", `"Equivalent"`, "", ""},
	{"admissionregistration/v1", "SetDefaults_MatchResources", "", "admissionregistration/v1.MatchResources", "namespaceSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_MatchResources", "", "admissionregistration/v1.MatchResources", "objectSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1", "SetDefaults_MutatingAdmissionPolicySpec", "", "admissionregistration/v1.MutatingAdmissionPolicySpec", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	// admissionregistration.k8s.io/v1beta1.
	{"admissionregistration/v1beta1", "SetDefaults_MutatingAdmissionPolicySpec", "", "admissionregistration/v1beta1.MutatingAdmissionPolicySpec", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	{"admissionregistration/v1beta1", "SetDefaults_MatchResources", "", "admissionregistration/v1beta1.MatchResources", "matchPolicy", "set_if_nil", `"Equivalent"`, "", ""},
	{"admissionregistration/v1beta1", "SetDefaults_MatchResources", "", "admissionregistration/v1beta1.MatchResources", "namespaceSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1beta1", "SetDefaults_MatchResources", "", "admissionregistration/v1beta1.MatchResources", "objectSelector", "allocate_if_nil", "{}", "", ""},
	// admissionregistration.k8s.io/v1alpha1.
	{"admissionregistration/v1alpha1", "SetDefaults_MutatingAdmissionPolicySpec", "", "admissionregistration/v1alpha1.MutatingAdmissionPolicySpec", "failurePolicy", "set_if_nil", `"Fail"`, "", ""},
	{"admissionregistration/v1alpha1", "SetDefaults_MatchResources", "", "admissionregistration/v1alpha1.MatchResources", "matchPolicy", "set_if_nil", `"Equivalent"`, "", ""},
	{"admissionregistration/v1alpha1", "SetDefaults_MatchResources", "", "admissionregistration/v1alpha1.MatchResources", "namespaceSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1alpha1", "SetDefaults_MatchResources", "", "admissionregistration/v1alpha1.MatchResources", "objectSelector", "allocate_if_nil", "{}", "", ""},
	{"admissionregistration/v1alpha1", "SetDefaults_ParamRef", "", "admissionregistration/v1alpha1.ParamRef", "parameterNotFoundAction", "set_if_nil", `"Deny"`, "", ""},
	// flowcontrol.apiserver.k8s.io/v1.
	{"flowcontrol/v1", "SetDefaults_FlowSchemaSpec", "", "flowcontrol/v1.FlowSchemaSpec", "matchingPrecedence", "set_if_empty", "1000", "", ""},
	{"flowcontrol/v1", "SetDefaults_ExemptPriorityLevelConfiguration", "", "flowcontrol/v1.ExemptPriorityLevelConfiguration", "nominalConcurrencyShares", "set_if_nil", "0", "", ""},
	{"flowcontrol/v1", "SetDefaults_ExemptPriorityLevelConfiguration", "", "flowcontrol/v1.ExemptPriorityLevelConfiguration", "lendablePercent", "set_if_nil", "0", "", ""},
	{"flowcontrol/v1", "SetDefaults_LimitedPriorityLevelConfiguration", "", "flowcontrol/v1.LimitedPriorityLevelConfiguration", "nominalConcurrencyShares", "set_if_nil", "30", "", ""},
	{"flowcontrol/v1", "SetDefaults_LimitedPriorityLevelConfiguration", "", "flowcontrol/v1.LimitedPriorityLevelConfiguration", "lendablePercent", "set_if_nil", "0", "", ""},
	{"flowcontrol/v1", "SetDefaults_QueuingConfiguration", "", "flowcontrol/v1.QueuingConfiguration", "handSize", "set_if_empty", "8", "", ""},
	{"flowcontrol/v1", "SetDefaults_QueuingConfiguration", "", "flowcontrol/v1.QueuingConfiguration", "queues", "set_if_empty", "64", "", ""},
	{"flowcontrol/v1", "SetDefaults_QueuingConfiguration", "", "flowcontrol/v1.QueuingConfiguration", "queueLengthLimit", "set_if_empty", "50", "", ""},
	// resource.k8s.io/v1.
	{"resource/v1", "SetDefaults_ExactDeviceRequest", "", "resource/v1.ExactDeviceRequest", "allocationMode", "set_if_empty", `"ExactCount"`, "", ""},
	{"resource/v1", "SetDefaults_ExactDeviceRequest", "", "resource/v1.ExactDeviceRequest", "count", "computed", "1", "resource.exactCountDefault", ""},
	{"resource/v1", "SetDefaults_DeviceSubRequest", "", "resource/v1.DeviceSubRequest", "allocationMode", "set_if_empty", `"ExactCount"`, "", ""},
	{"resource/v1", "SetDefaults_DeviceSubRequest", "", "resource/v1.DeviceSubRequest", "count", "computed", "1", "resource.exactCountDefault", ""},
	{"resource/v1", "SetDefaults_DeviceTaint", "", "resource/v1.DeviceTaint", "timeAdded", "computed", "", "resource.deviceTaintTimeAdded", ""},
	// resource.k8s.io/v1beta2.
	{"resource/v1beta2", "SetDefaults_ExactDeviceRequest", "", "resource/v1beta2.ExactDeviceRequest", "allocationMode", "set_if_empty", `"ExactCount"`, "", ""},
	{"resource/v1beta2", "SetDefaults_ExactDeviceRequest", "", "resource/v1beta2.ExactDeviceRequest", "count", "computed", "1", "resource.exactCountDefault", ""},
	{"resource/v1beta2", "SetDefaults_DeviceSubRequest", "", "resource/v1beta2.DeviceSubRequest", "allocationMode", "set_if_empty", `"ExactCount"`, "", ""},
	{"resource/v1beta2", "SetDefaults_DeviceSubRequest", "", "resource/v1beta2.DeviceSubRequest", "count", "computed", "1", "resource.exactCountDefault", ""},
	{"resource/v1beta2", "SetDefaults_DeviceTaint", "", "resource/v1beta2.DeviceTaint", "timeAdded", "computed", "", "resource.deviceTaintTimeAdded", ""},
	// resource.k8s.io/v1beta1.
	{"resource/v1beta1", "SetDefaults_DeviceRequest", "", "resource/v1beta1.DeviceRequest", "allocationMode", "computed", `"ExactCount"`, "resourceV1beta1.deviceRequestAllocationMode", ""},
	{"resource/v1beta1", "SetDefaults_DeviceRequest", "", "resource/v1beta1.DeviceRequest", "count", "computed", "1", "resourceV1beta1.deviceRequestCount", ""},
	{"resource/v1beta1", "SetDefaults_DeviceSubRequest", "", "resource/v1beta1.DeviceSubRequest", "allocationMode", "set_if_empty", `"ExactCount"`, "", ""},
	{"resource/v1beta1", "SetDefaults_DeviceSubRequest", "", "resource/v1beta1.DeviceSubRequest", "count", "computed", "1", "resource.exactCountDefault", ""},
	{"resource/v1beta1", "SetDefaults_DeviceTaint", "", "resource/v1beta1.DeviceTaint", "timeAdded", "computed", "", "resource.deviceTaintTimeAdded", ""},
	// resource.k8s.io/v1alpha3.
	{"resource/v1alpha3", "SetDefaults_DeviceTaint", "", "resource/v1alpha3.DeviceTaint", "timeAdded", "computed", "", "resource.deviceTaintTimeAdded", ""},
	{"resource/v1alpha3", "SetDefaults_ResourcePoolStatusRequestSpec", "", "resource/v1alpha3.ResourcePoolStatusRequestSpec", "limit", "set_if_nil", "100", "", ""},
	// certificates.k8s.io/v1beta1.
	{"certificates/v1beta1", "SetDefaults_CertificateSigningRequestSpec", "", "certificates/v1beta1.CertificateSigningRequestSpec", "usages", "computed", `["digital signature","key encipherment"]`, "certificatesV1beta1.csrUsages", ""},
	{"certificates/v1beta1", "SetDefaults_CertificateSigningRequestSpec", "", "certificates/v1beta1.CertificateSigningRequestSpec", "signerName", "computed", "", "certificatesV1beta1.csrSignerName", ""},
	{"certificates/v1beta1", "SetDefaults_CertificateSigningRequestCondition", "", "certificates/v1beta1.CertificateSigningRequestCondition", "status", "set_if_empty", `"True"`, "", ""},
	// apiextensions.k8s.io/v1.
	{"apiextensions/v1", "SetDefaults_CustomResourceDefinition", "apiextensions/v1.CustomResourceDefinition", "apiextensions/v1.CustomResourceDefinitionStatus", "storedVersions", "computed", "", "crd.storedVersionsFromSpec", ""},
	{"apiextensions/v1", "SetDefaults_CustomResourceDefinitionSpec", "", "apiextensions/v1.CustomResourceDefinitionNames", "singular", "computed", "", "crd.singularFromKind", ""},
	{"apiextensions/v1", "SetDefaults_CustomResourceDefinitionSpec", "", "apiextensions/v1.CustomResourceDefinitionNames", "listKind", "computed", "", "crd.listKindFromKind", ""},
	{"apiextensions/v1", "SetDefaults_CustomResourceDefinitionSpec", "", "apiextensions/v1.CustomResourceDefinitionSpec", "conversion", "computed", `{"strategy":"None"}`, "crd.defaultConversion", ""},
	{"apiextensions/v1", "SetDefaults_ServiceReference", "", "apiextensions/v1.ServiceReference", "port", "set_if_nil", "443", "", ""},
	// apiregistration.k8s.io/v1.
	{"apiregistration/v1", "SetDefaults_ServiceReference", "", "apiregistration/v1.ServiceReference", "port", "set_if_nil", "443", "", ""},
}

func (x *extractor) msgByRef(ref string) *msgState {
	key, name, ok := strings.Cut(ref, ".")
	if !ok {
		return nil
	}
	g := x.byKey[key]
	if g == nil {
		return nil
	}
	return g.byName[name]
}

func findField(m *msgState, key string) *irField {
	for _, f := range m.ir.Fields {
		if fieldKey(f) == key {
			return f
		}
	}
	return nil
}

// buildDefaults validates curatedDefaults against the reflected schema and
// expands the type-level SetDefaults_ResourceList rule to every ResourceList
// field of every group.
func (x *extractor) buildDefaults() error {
	for _, d := range curatedDefaults {
		g := x.byKey[d.group]
		if g == nil {
			return fmt.Errorf("%s: unknown group %s", d.fn, d.group)
		}
		if err := checkGate(d.gate); err != nil {
			return fmt.Errorf("%s: %w", d.fn, err)
		}
		if d.op == "computed" && d.rule == "" {
			return fmt.Errorf("%s: computed default without a rule", d.fn)
		}
		if typeName, ok := strings.CutPrefix(d.msg, "*"); ok {
			// Type-level rule: defaulter-gen applies it to every field whose Go
			// type is the named core/v1 type (e.g. ResourceList).
			n := 0
			for _, og := range x.groups {
				for _, m := range og.msgs {
					for i, f := range m.ir.Fields {
						ft := m.sfs[i].Type
						if ft.PkgPath() != "k8s.io/api/core/v1" || ft.Name() != typeName {
							continue
						}
						if err := checkDefaultValue(f, d.op, d.value); err != nil {
							return fmt.Errorf("%s: %s.%s: %w", d.fn, msgRef(m.t, og), fieldKey(f), err)
						}
						g.defaults = append(g.defaults, irDefault{Msg: msgRef(m.t, og), Field: fieldKey(f), Op: d.op, Value: d.value, Source: "set_defaults", Func: d.fn, Rule: d.rule, Gate: d.gate})
						n++
					}
				}
			}
			if n == 0 {
				return fmt.Errorf("%s: no field of type core/v1.%s", d.fn, typeName)
			}
			continue
		}
		m := x.msgByRef(d.msg)
		if m == nil {
			return fmt.Errorf("%s: unknown message %s", d.fn, d.msg)
		}
		if d.root != "" {
			r := x.msgByRef(d.root)
			if r == nil || !r.ir.Object {
				return fmt.Errorf("%s: root %s is not an object", d.fn, d.root)
			}
		}
		f := findField(m, d.field)
		if f == nil {
			return fmt.Errorf("%s: %s has no field %s", d.fn, d.msg, d.field)
		}
		v := d.value
		if v != "" {
			cv, err := canonicalJSON(v)
			if err != nil {
				return fmt.Errorf("%s: %w", d.fn, err)
			}
			v = cv
		}
		if err := checkDefaultValue(f, d.op, v); err != nil {
			return fmt.Errorf("%s: %s.%s: %w", d.fn, d.msg, d.field, err)
		}
		g.defaults = append(g.defaults, irDefault{Msg: d.msg, Field: d.field, Root: d.root, Op: d.op, Value: v, Source: "set_defaults", Func: d.fn, Rule: d.rule, Gate: d.gate})
	}
	for _, g := range x.groups {
		sort.SliceStable(g.defaults, func(i, j int) bool {
			a, b := g.defaults[i], g.defaults[j]
			if a.Msg != b.Msg {
				return a.Msg < b.Msg
			}
			if a.Field != b.Field {
				return a.Field < b.Field
			}
			if a.Root != b.Root {
				return a.Root < b.Root
			}
			if a.Source != b.Source {
				return a.Source < b.Source
			}
			return a.Func < b.Func
		})
	}
	return nil
}
