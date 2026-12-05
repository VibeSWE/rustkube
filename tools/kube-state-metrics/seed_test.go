package ksm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

// SeedNamespace holds every namespaced seeded object; cluster-scoped seeded
// objects are named `ksm-*`. The metric filter (`keepSample`) keys on both,
// so the same comparison works against a reference cluster.
const SeedNamespace = "ksm-e2e"

// SeedPrefix is the default cluster-scoped name prefix for the golden snapshot.
const SeedPrefix = "ksm-"

// SeedConfig parameterizes the namespace and cluster-scoped object prefix used
// by SeedObjectsWithConfig so reference-cluster runs can use run-unique names
// and never collide with or touch pre-existing cluster objects.
type SeedConfig struct {
	Namespace string
	Prefix    string
}

// DefaultSeedConfig returns the deterministic names used for the golden snapshot.
func DefaultSeedConfig() SeedConfig {
	return SeedConfig{Namespace: SeedNamespace, Prefix: SeedPrefix}
}

// UniqueSeedConfig returns a run-unique namespace and cluster-object prefix.
func UniqueSeedConfig(t *testing.T) SeedConfig {
	t.Helper()
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("random seed tag: %v", err)
	}
	tag := hex.EncodeToString(b[:])
	return SeedConfig{
		Namespace: "ksm-ref-" + tag,
		Prefix:    "ksm-ref-" + tag + "-",
	}
}

// registerUIDCleanup registers a UID-preconditioned DELETE in t.Cleanup ONLY
// after a CREATE has already succeeded, ensuring pre-existing cluster objects
// can never be deleted even on partial seed failure or name reuse.
func registerUIDCleanup(t *testing.T, what string, uid types.UID, del func(context.Context, metav1.DeleteOptions) error) {
	t.Helper()
	u := uid
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		err := del(cleanCtx, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &u},
		})
		if err != nil && !apierrors.IsNotFound(err) {
			t.Logf("cleanup %s (uid=%s): %v", what, u, err)
		}
	})
}

// generateValidCSRAndCert produces a genuine ECDSA P-256 key, a valid PEM
// PKCS#10 CSR, and a valid self-signed PEM X.509 certificate with a
// deterministic signature length (71-byte ASN.1 DER ECDSA signature) so the
// certificate PEM byte length (`kube_certificatesigningrequest_cert_length`)
// is identical across runs.
func generateValidCSRAndCert(t *testing.T) (csrPEM, certPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	subj := pkix.Name{CommonName: "ksm-test-client"}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: subj,
	}, priv)
	if err != nil {
		t.Fatalf("create PKCS#10 CSR: %v", err)
	}
	csrPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subj,
		NotBefore:             seedTime.Time,
		NotAfter:              seedTime.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	for range 128 {
		certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatalf("create X.509 certificate: %v", err)
		}
		parsed, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatalf("parse generated X.509 certificate: %v", err)
		}
		// Pick a standard 71-byte ECDSA ASN.1 signature (~50% probability per
		// draw) so len(certPEM) is strictly deterministic across runs.
		if len(parsed.Signature) == 71 {
			certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
			return csrPEM, certPEM
		}
	}
	t.Fatalf("could not generate deterministic-length ECDSA X.509 certificate")
	return nil, nil
}

// seedTime is the fixed timestamp of every status time field we write, so
// the derived metric values (`*_start_time`, `*_ready_time`, ...) are
// deterministic; only creation timestamps / resourceVersions vary.
var seedTime = metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))

func i32(v int32) *int32    { return &v }
func i64(v int64) *int64    { return &v }
func boolp(v bool) *bool    { return &v }
func strp(v string) *string { return &v }

func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("seed %s: %v", what, err)
	}
}

var webLabels = map[string]string{"app": "web"}

func podTemplate() corev1.PodTemplateSpec {
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: webLabels},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name:  "app",
			Image: "registry.example/web:1.0",
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
				Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m"), corev1.ResourceMemory: resource.MustParse("128Mi")},
			},
		}}},
	}
}

// SeedObjects creates one (or two) objects of every kube-state-metrics
// default resource family using the default golden names.
func SeedObjects(ctx context.Context, t *testing.T, cs kubernetes.Interface) {
	t.Helper()
	SeedObjectsWithConfig(ctx, t, cs, DefaultSeedConfig(), false)
}

// SeedObjectsWithConfig creates the full seeded object set using `cfg`. When
// `cleanup` is true, each created top-level object registers a
// UID-preconditioned DELETE in t.Cleanup ONLY after its CREATE succeeds.
func SeedObjectsWithConfig(ctx context.Context, t *testing.T, cs kubernetes.Interface, cfg SeedConfig, cleanup bool) {
	t.Helper()
	ns := cfg.Namespace
	pfx := cfg.Prefix
	nodeName := pfx + "node-1"
	scName := pfx + "fast"
	pvName := pfx + "pv-1"
	vaName := pfx + "va-1"
	csrName := pfx + "csr-1"
	vwcName := pfx + "vwc"
	mwcName := pfx + "mwc"
	vapName := pfx + "vap"
	vapbName := pfx + "vapb"
	mapName := pfx + "map"
	mapbName := pfx + "mapb"
	ingressClass := pfx + "nginx"
	core := cs.CoreV1()

	nsObj, err := core.Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: ns, Labels: map[string]string{"team": "ksm"},
	}}, metav1.CreateOptions{})
	must(t, "namespace", err)
	if cleanup {
		registerUIDCleanup(t, "namespace/"+ns, nsObj.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return core.Namespaces().Delete(c, ns, o)
		})
	}
	// Create the `default` ServiceAccount so Pod creation passes upstream's
	// built-in ServiceAccount admission plugin even when no controller-manager
	// is running (ignore AlreadyExists when a controller already created it).
	if _, err := core.ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
	}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		must(t, "default serviceaccount", err)
	}

	// --- Node (cluster-scoped) + status.
	node, err := core.Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: nodeName, Labels: map[string]string{"kubernetes.io/os": "linux"}},
		Spec:       corev1.NodeSpec{PodCIDR: "10.244.1.0/24", PodCIDRs: []string{"10.244.1.0/24"}, ProviderID: "rustkube://" + nodeName},
	}, metav1.CreateOptions{})
	must(t, "node", err)
	if cleanup {
		registerUIDCleanup(t, "node/"+nodeName, node.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return core.Nodes().Delete(c, nodeName, o)
		})
	}
	node.Status = corev1.NodeStatus{
		Capacity:    corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("4"), corev1.ResourceMemory: resource.MustParse("8Gi"), corev1.ResourcePods: resource.MustParse("110")},
		Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("3800m"), corev1.ResourceMemory: resource.MustParse("7Gi"), corev1.ResourcePods: resource.MustParse("110")},
		Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionTrue, Reason: "KubeletReady",
			LastHeartbeatTime: seedTime, LastTransitionTime: seedTime,
		}},
		Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.0.2.10"}},
		NodeInfo: corev1.NodeSystemInfo{
			KernelVersion: "6.8.0", OSImage: "RustKube Test OS", ContainerRuntimeVersion: "rustkube://0.0.1",
			KubeletVersion: "v1.37.3", KubeProxyVersion: "v1.37.3", OperatingSystem: "linux", Architecture: "amd64",
			SystemUUID: "00000000-0000-0000-0000-000000000001",
		},
	}
	_, err = core.Nodes().UpdateStatus(ctx, node, metav1.UpdateOptions{})
	must(t, "node status", err)

	// --- Pod + status.
	pod, err := core.Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-0", Labels: webLabels},
		Spec: func() corev1.PodSpec {
			s := podTemplate().Spec
			s.NodeName = nodeName
			s.ServiceAccountName = "default"
			return s
		}(),
	}, metav1.CreateOptions{})
	must(t, "pod", err)
	pod.Status = corev1.PodStatus{
		Phase:     corev1.PodRunning,
		HostIP:    "192.0.2.10",
		PodIP:     "10.244.1.5",
		PodIPs:    []corev1.PodIP{{IP: "10.244.1.5"}},
		StartTime: &seedTime,
		QOSClass:  corev1.PodQOSBurstable,
		Conditions: []corev1.PodCondition{
			{Type: corev1.PodScheduled, Status: corev1.ConditionTrue, LastTransitionTime: seedTime},
			{Type: corev1.PodInitialized, Status: corev1.ConditionTrue, LastTransitionTime: seedTime},
			{Type: corev1.ContainersReady, Status: corev1.ConditionTrue, LastTransitionTime: seedTime},
			{Type: corev1.PodReady, Status: corev1.ConditionTrue, LastTransitionTime: seedTime},
		},
		ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app", Ready: true, Started: boolp(true), RestartCount: 2,
			Image: "registry.example/web:1.0", ImageID: "registry.example/web@sha256:0000000000000000000000000000000000000000000000000000000000000001",
			ContainerID: "rustkube://0123456789abcdef",
			State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: seedTime}},
			LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 137, Reason: "OOMKilled", StartedAt: seedTime, FinishedAt: seedTime,
			}},
		}},
	}
	_, err = core.Pods(ns).UpdateStatus(ctx, pod, metav1.UpdateOptions{})
	must(t, "pod status", err)

	// --- Workloads.
	dep, err := cs.AppsV1().Deployments(ns).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Labels: webLabels},
		Spec: appsv1.DeploymentSpec{
			Replicas: i32(2), Selector: &metav1.LabelSelector{MatchLabels: webLabels}, Template: podTemplate(),
		},
	}, metav1.CreateOptions{})
	must(t, "deployment", err)
	dep.Status = appsv1.DeploymentStatus{
		ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 2, ReadyReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 1,
		Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionFalse, Reason: "MinimumReplicasUnavailable", LastUpdateTime: seedTime, LastTransitionTime: seedTime}},
	}
	_, err = cs.AppsV1().Deployments(ns).UpdateStatus(ctx, dep, metav1.UpdateOptions{})
	must(t, "deployment status", err)

	rs, err := cs.AppsV1().ReplicaSets(ns).Create(ctx, &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "web-6d4b75cb6d", Labels: webLabels},
		Spec:       appsv1.ReplicaSetSpec{Replicas: i32(2), Selector: &metav1.LabelSelector{MatchLabels: webLabels}, Template: podTemplate()},
	}, metav1.CreateOptions{})
	must(t, "replicaset", err)
	rs.Status = appsv1.ReplicaSetStatus{Replicas: 2, FullyLabeledReplicas: 2, ReadyReplicas: 1, AvailableReplicas: 1, ObservedGeneration: 1}
	_, err = cs.AppsV1().ReplicaSets(ns).UpdateStatus(ctx, rs, metav1.UpdateOptions{})
	must(t, "replicaset status", err)

	ds, err := cs.AppsV1().DaemonSets(ns).Create(ctx, &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "agent", Labels: map[string]string{"app": "agent"}},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "agent"}},
			Template: func() corev1.PodTemplateSpec {
				p := podTemplate()
				p.Labels = map[string]string{"app": "agent"}
				return p
			}(),
		},
	}, metav1.CreateOptions{})
	must(t, "daemonset", err)
	ds.Status = appsv1.DaemonSetStatus{CurrentNumberScheduled: 1, DesiredNumberScheduled: 1, NumberReady: 1, NumberAvailable: 1, UpdatedNumberScheduled: 1, ObservedGeneration: 1}
	_, err = cs.AppsV1().DaemonSets(ns).UpdateStatus(ctx, ds, metav1.UpdateOptions{})
	must(t, "daemonset status", err)

	sts, err := cs.AppsV1().StatefulSets(ns).Create(ctx, &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Labels: map[string]string{"app": "db"}},
		Spec: appsv1.StatefulSetSpec{
			Replicas: i32(3), ServiceName: "db",
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}},
			Template: func() corev1.PodTemplateSpec {
				p := podTemplate()
				p.Labels = map[string]string{"app": "db"}
				return p
			}(),
		},
	}, metav1.CreateOptions{})
	must(t, "statefulset", err)
	sts.Status = appsv1.StatefulSetStatus{Replicas: 3, ReadyReplicas: 2, CurrentReplicas: 3, UpdatedReplicas: 3, AvailableReplicas: 2, ObservedGeneration: 1, CurrentRevision: "db-7c9f", UpdateRevision: "db-7c9f"}
	_, err = cs.AppsV1().StatefulSets(ns).UpdateStatus(ctx, sts, metav1.UpdateOptions{})
	must(t, "statefulset status", err)

	rc, err := core.ReplicationControllers(ns).Create(ctx, &corev1.ReplicationController{
		ObjectMeta: metav1.ObjectMeta{Name: "legacy"},
		Spec: corev1.ReplicationControllerSpec{
			Replicas: i32(1), Selector: map[string]string{"app": "legacy"},
			Template: func() *corev1.PodTemplateSpec {
				p := podTemplate()
				p.Labels = map[string]string{"app": "legacy"}
				return &p
			}(),
		},
	}, metav1.CreateOptions{})
	must(t, "replicationcontroller", err)
	rc.Status = corev1.ReplicationControllerStatus{Replicas: 1, FullyLabeledReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1, ObservedGeneration: 1}
	_, err = core.ReplicationControllers(ns).UpdateStatus(ctx, rc, metav1.UpdateOptions{})
	must(t, "replicationcontroller status", err)

	// --- batch/v1.
	job, err := cs.BatchV1().Jobs(ns).Create(ctx, &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: "migrate"},
		Spec: batchv1.JobSpec{
			Completions: i32(1), Parallelism: i32(1), ActiveDeadlineSeconds: i64(600),
			Template: func() corev1.PodTemplateSpec {
				p := podTemplate()
				p.Labels = nil
				p.Spec.RestartPolicy = corev1.RestartPolicyNever
				return p
			}(),
		},
	}, metav1.CreateOptions{})
	must(t, "job", err)
	job.Status = batchv1.JobStatus{
		Succeeded: 1, StartTime: &seedTime, CompletionTime: &seedTime,
		Conditions: []batchv1.JobCondition{
			{Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastProbeTime: seedTime, LastTransitionTime: seedTime},
			{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastProbeTime: seedTime, LastTransitionTime: seedTime},
		},
	}
	_, err = cs.BatchV1().Jobs(ns).UpdateStatus(ctx, job, metav1.UpdateOptions{})
	must(t, "job status", err)

	cj, err := cs.BatchV1().CronJobs(ns).Create(ctx, &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly"},
		Spec: batchv1.CronJobSpec{
			Schedule: "0 3 * * *",
			JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{Template: func() corev1.PodTemplateSpec {
				p := podTemplate()
				p.Labels = nil
				p.Spec.RestartPolicy = corev1.RestartPolicyOnFailure
				return p
			}()}},
		},
	}, metav1.CreateOptions{})
	must(t, "cronjob", err)
	cj.Status = batchv1.CronJobStatus{LastScheduleTime: &seedTime, LastSuccessfulTime: &seedTime}
	_, err = cs.BatchV1().CronJobs(ns).UpdateStatus(ctx, cj, metav1.UpdateOptions{})
	must(t, "cronjob status", err)

	// --- Networking / discovery.
	_, err = core.Services(ns).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Labels: webLabels},
		Spec: corev1.ServiceSpec{
			ClusterIP: corev1.ClusterIPNone, Selector: webLabels,
			Ports: []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt32(8080), Protocol: corev1.ProtocolTCP}},
		},
	}, metav1.CreateOptions{})
	must(t, "service", err)

	_, err = cs.DiscoveryV1().EndpointSlices(ns).Create(ctx, &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "web-abcde", Labels: map[string]string{discoveryv1.LabelServiceName: "web"}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.1.5"},
			Conditions: discoveryv1.EndpointConditions{Ready: boolp(true), Serving: boolp(true), Terminating: boolp(false)},
			NodeName:   strp(nodeName),
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: ns, Name: "web-0"},
		}},
		Ports: []discoveryv1.EndpointPort{{Name: strp("http"), Port: i32(8080), Protocol: func() *corev1.Protocol { p := corev1.ProtocolTCP; return &p }()}},
	}, metav1.CreateOptions{})
	must(t, "endpointslice", err)

	pathType := networkingv1.PathTypePrefix
	_, err = cs.NetworkingV1().Ingresses(ns).Create(ctx, &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "web"},
		Spec: networkingv1.IngressSpec{
			IngressClassName: strp(ingressClass),
			TLS:              []networkingv1.IngressTLS{{Hosts: []string{"web.example.com"}, SecretName: "web-tls"}},
			Rules: []networkingv1.IngressRule{{Host: "web.example.com", IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
				Paths: []networkingv1.HTTPIngressPath{{Path: "/", PathType: &pathType, Backend: networkingv1.IngressBackend{
					Service: &networkingv1.IngressServiceBackend{Name: "web", Port: networkingv1.ServiceBackendPort{Number: 80}},
				}}},
			}}}},
		},
	}, metav1.CreateOptions{})
	must(t, "ingress", err)

	_, err = cs.NetworkingV1().NetworkPolicies(ns).Create(ctx, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}, metav1.CreateOptions{})
	must(t, "networkpolicy", err)

	// --- Config.
	_, err = core.ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "app-config"}, Data: map[string]string{"mode": "prod"},
	}, metav1.CreateOptions{})
	must(t, "configmap", err)
	_, err = core.Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "app-secret"}, Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"password": []byte("hunter2")},
	}, metav1.CreateOptions{})
	must(t, "secret", err)

	// --- Storage.
	sc, err := cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: scName},
		Provisioner: "local.csi.rustkube.io",
	}, metav1.CreateOptions{})
	must(t, "storageclass", err)
	if cleanup {
		registerUIDCleanup(t, "storageclass/"+scName, sc.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.StorageV1().StorageClasses().Delete(c, scName, o)
		})
	}

	pv, err := core.PersistentVolumes().Create(ctx, &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: pvName},
		Spec: corev1.PersistentVolumeSpec{
			Capacity:                      corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			AccessModes:                   []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
			StorageClassName:              scName,
			PersistentVolumeSource:        corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/srv/" + pvName}},
			ClaimRef:                      &corev1.ObjectReference{Kind: "PersistentVolumeClaim", Namespace: ns, Name: "data"},
		},
	}, metav1.CreateOptions{})
	must(t, "persistentvolume", err)
	if cleanup {
		registerUIDCleanup(t, "pv/"+pvName, pv.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return core.PersistentVolumes().Delete(c, pvName, o)
		})
	}
	pv.Status = corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound, LastPhaseTransitionTime: &seedTime}
	_, err = core.PersistentVolumes().UpdateStatus(ctx, pv, metav1.UpdateOptions{})
	must(t, "persistentvolume status", err)

	pvc, err := core.PersistentVolumeClaims(ns).Create(ctx, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: strp(scName),
			VolumeName:       pvName,
			Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}},
		},
	}, metav1.CreateOptions{})
	must(t, "persistentvolumeclaim", err)
	pvc.Status = corev1.PersistentVolumeClaimStatus{
		Phase: corev1.ClaimBound, AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
		Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
	}
	_, err = core.PersistentVolumeClaims(ns).UpdateStatus(ctx, pvc, metav1.UpdateOptions{})
	must(t, "persistentvolumeclaim status", err)

	va, err := cs.StorageV1().VolumeAttachments().Create(ctx, &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: vaName},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "local.csi.rustkube.io", NodeName: nodeName,
			Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: strp(pvName)},
		},
	}, metav1.CreateOptions{})
	must(t, "volumeattachment", err)
	if cleanup {
		registerUIDCleanup(t, "volumeattachment/"+vaName, va.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.StorageV1().VolumeAttachments().Delete(c, vaName, o)
		})
	}
	va.Status = storagev1.VolumeAttachmentStatus{Attached: true, AttachmentMetadata: map[string]string{"devicePath": "/dev/ksm0"}}
	_, err = cs.StorageV1().VolumeAttachments().UpdateStatus(ctx, va, metav1.UpdateOptions{})
	must(t, "volumeattachment status", err)

	// --- Policy / quota.
	minAvail := intstr.FromInt32(1)
	pdb, err := cs.PolicyV1().PodDisruptionBudgets(ns).Create(ctx, &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "web-pdb"},
		Spec:       policyv1.PodDisruptionBudgetSpec{MinAvailable: &minAvail, Selector: &metav1.LabelSelector{MatchLabels: webLabels}},
	}, metav1.CreateOptions{})
	must(t, "poddisruptionbudget", err)
	pdb.Status = policyv1.PodDisruptionBudgetStatus{ObservedGeneration: 1, DisruptionsAllowed: 0, CurrentHealthy: 1, DesiredHealthy: 1, ExpectedPods: 1}
	_, err = cs.PolicyV1().PodDisruptionBudgets(ns).UpdateStatus(ctx, pdb, metav1.UpdateOptions{})
	must(t, "poddisruptionbudget status", err)

	rq, err := core.ResourceQuotas(ns).Create(ctx, &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Name: "compute"},
		Spec:       corev1.ResourceQuotaSpec{Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10"), corev1.ResourceRequestsCPU: resource.MustParse("2")}},
	}, metav1.CreateOptions{})
	must(t, "resourcequota", err)
	rq.Status = corev1.ResourceQuotaStatus{
		Hard: rq.Spec.Hard,
		Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("1"), corev1.ResourceRequestsCPU: resource.MustParse("100m")},
	}
	_, err = core.ResourceQuotas(ns).UpdateStatus(ctx, rq, metav1.UpdateOptions{})
	must(t, "resourcequota status", err)

	_, err = core.LimitRanges(ns).Create(ctx, &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Name: "limits"},
		Spec: corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{
			Type:           corev1.LimitTypeContainer,
			Default:        corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("500m")},
			DefaultRequest: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")},
			Max:            corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2")},
		}}},
	}, metav1.CreateOptions{})
	must(t, "limitrange", err)

	// --- autoscaling/v2.
	hpa, err := cs.AutoscalingV2().HorizontalPodAutoscalers(ns).Create(ctx, &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Name: "web"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "web"},
			MinReplicas:    i32(2), MaxReplicas: 6,
			Metrics: []autoscalingv2.MetricSpec{
				{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricSource{
					Name: corev1.ResourceCPU, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.UtilizationMetricType, AverageUtilization: i32(70)},
				}},
				{Type: autoscalingv2.ResourceMetricSourceType, Resource: &autoscalingv2.ResourceMetricSource{
					Name: corev1.ResourceMemory, Target: autoscalingv2.MetricTarget{Type: autoscalingv2.AverageValueMetricType, AverageValue: func() *resource.Quantity { q := resource.MustParse("100Mi"); return &q }()},
				}},
			},
		},
	}, metav1.CreateOptions{})
	must(t, "horizontalpodautoscaler", err)
	hpa.Status = autoscalingv2.HorizontalPodAutoscalerStatus{
		CurrentReplicas: 2, DesiredReplicas: 3, ObservedGeneration: i64(1), LastScaleTime: &seedTime,
		Conditions: []autoscalingv2.HorizontalPodAutoscalerCondition{{Type: autoscalingv2.AbleToScale, Status: corev1.ConditionTrue, Reason: "ReadyForNewScale", LastTransitionTime: seedTime}},
	}
	_, err = cs.AutoscalingV2().HorizontalPodAutoscalers(ns).UpdateStatus(ctx, hpa, metav1.UpdateOptions{})
	must(t, "horizontalpodautoscaler status", err)

	// --- coordination.k8s.io/v1.
	renew := metav1.NewMicroTime(seedTime.Time)
	_, err = cs.CoordinationV1().Leases(ns).Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "leader"},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity: strp("web-0"), LeaseDurationSeconds: i32(15), RenewTime: &renew, AcquireTime: &renew,
		},
	}, metav1.CreateOptions{})
	must(t, "lease", err)

	// --- certificates.k8s.io/v1 (real ECDSA PKCS#10 CSR + /approval + real PEM X.509 cert onto /status).
	csrPEM, certPEM := generateValidCSRAndCert(t)
	csr, err := cs.CertificatesV1().CertificateSigningRequests().Create(ctx, &certificatesv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: csrName},
		Spec: certificatesv1.CertificateSigningRequestSpec{
			Request:    csrPEM,
			SignerName: "example.com/ksm-test",
			Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
		},
	}, metav1.CreateOptions{})
	must(t, "certificatesigningrequest", err)
	if cleanup {
		registerUIDCleanup(t, "csr/"+csrName, csr.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.CertificatesV1().CertificateSigningRequests().Delete(c, csrName, o)
		})
	}
	csr.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{
		Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue, Reason: "KSMTest", LastUpdateTime: seedTime, LastTransitionTime: seedTime,
	}}
	csr, err = cs.CertificatesV1().CertificateSigningRequests().UpdateApproval(ctx, csr.Name, csr, metav1.UpdateOptions{})
	must(t, "certificatesigningrequest approval", err)
	csr.Status.Certificate = certPEM
	_, err = cs.CertificatesV1().CertificateSigningRequests().UpdateStatus(ctx, csr, metav1.UpdateOptions{})
	must(t, "certificatesigningrequest status", err)

	// --- admissionregistration.k8s.io/v1 (every webhook and policy targets a
	// non-existent `ksm.example.com/v1/gadgets` resource so live admission of
	// standard resources is unaffected).
	sideEffects := admissionregistrationv1.SideEffectClassNone
	webhookRules := []admissionregistrationv1.RuleWithOperations{{
		Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
		Rule:       admissionregistrationv1.Rule{APIGroups: []string{"ksm.example.com"}, APIVersions: []string{"v1"}, Resources: []string{"gadgets"}},
	}}
	svcRef := func() admissionregistrationv1.WebhookClientConfig {
		return admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Namespace: ns, Name: "web", Path: strp("/validate")}}
	}
	vwc, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: vwcName},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{
			Name: "vgadget.ksm.example.com", ClientConfig: svcRef(), Rules: webhookRules,
			SideEffects: &sideEffects, AdmissionReviewVersions: []string{"v1"},
		}},
	}, metav1.CreateOptions{})
	must(t, "validatingwebhookconfiguration", err)
	if cleanup {
		registerUIDCleanup(t, "vwc/"+vwcName, vwc.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Delete(c, vwcName, o)
		})
	}
	mwc, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: mwcName},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name: "mgadget.ksm.example.com", ClientConfig: svcRef(), Rules: webhookRules,
			SideEffects: &sideEffects, AdmissionReviewVersions: []string{"v1"},
		}},
	}, metav1.CreateOptions{})
	must(t, "mutatingwebhookconfiguration", err)
	if cleanup {
		registerUIDCleanup(t, "mwc/"+mwcName, mwc.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Delete(c, mwcName, o)
		})
	}

	match := &admissionregistrationv1.MatchResources{ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
		RuleWithOperations: webhookRules[0],
	}}}
	vap, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: vapName},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			MatchConstraints: match,
			Validations:      []admissionregistrationv1.Validation{{Expression: "object.metadata.name != 'forbidden'"}},
		},
	}, metav1.CreateOptions{})
	must(t, "validatingadmissionpolicy", err)
	if cleanup {
		registerUIDCleanup(t, "vap/"+vapName, vap.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(c, vapName, o)
		})
	}
	vapb, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: vapbName},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: vapName, ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}, metav1.CreateOptions{})
	must(t, "validatingadmissionpolicybinding", err)
	if cleanup {
		registerUIDCleanup(t, "vapb/"+vapbName, vapb.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(c, vapbName, o)
		})
	}
	mapObj, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Create(ctx, &admissionregistrationv1.MutatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: mapName},
		Spec: admissionregistrationv1.MutatingAdmissionPolicySpec{
			MatchConstraints:   match,
			ReinvocationPolicy: admissionregistrationv1.NeverReinvocationPolicy,
			Mutations: []admissionregistrationv1.Mutation{{
				PatchType: admissionregistrationv1.PatchTypeApplyConfiguration,
				ApplyConfiguration: &admissionregistrationv1.ApplyConfiguration{
					Expression: "Object{metadata: Object.metadata{labels: {\"seen\": \"true\"}}}",
				},
			}},
		},
	}, metav1.CreateOptions{})
	must(t, "mutatingadmissionpolicy", err)
	if cleanup {
		registerUIDCleanup(t, "map/"+mapName, mapObj.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Delete(c, mapName, o)
		})
	}
	mapb, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().Create(ctx, &admissionregistrationv1.MutatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: mapbName},
		Spec:       admissionregistrationv1.MutatingAdmissionPolicyBindingSpec{PolicyName: mapName},
	}, metav1.CreateOptions{})
	must(t, "mutatingadmissionpolicybinding", err)
	if cleanup {
		registerUIDCleanup(t, "mapb/"+mapbName, mapb.UID, func(c context.Context, o metav1.DeleteOptions) error {
			return cs.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().Delete(c, mapbName, o)
		})
	}
}
