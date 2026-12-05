package ksm

import (
	"context"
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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
)

// SeedNamespace holds every namespaced seeded object; cluster-scoped seeded
// objects are named `ksm-*`. The metric filter (`keepSample`) keys on both,
// so the same comparison works against a reference cluster.
const SeedNamespace = "ksm-e2e"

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
// default resource family, with explicit status where KSM reports it.
func SeedObjects(ctx context.Context, t *testing.T, cs kubernetes.Interface) {
	t.Helper()
	ns := SeedNamespace
	core := cs.CoreV1()

	_, err := core.Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: ns, Labels: map[string]string{"team": "ksm"},
	}}, metav1.CreateOptions{})
	must(t, "namespace", err)

	// --- Node (cluster-scoped) + status.
	node, err := core.Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-node-1", Labels: map[string]string{"kubernetes.io/os": "linux"}},
		Spec:       corev1.NodeSpec{PodCIDR: "10.244.1.0/24", ProviderID: "rustkube://ksm-node-1"},
	}, metav1.CreateOptions{})
	must(t, "node", err)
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
			s.NodeName = "ksm-node-1"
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
			NodeName:   strp("ksm-node-1"),
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: ns, Name: "web-0"},
		}},
		Ports: []discoveryv1.EndpointPort{{Name: strp("http"), Port: i32(8080), Protocol: func() *corev1.Protocol { p := corev1.ProtocolTCP; return &p }()}},
	}, metav1.CreateOptions{})
	must(t, "endpointslice", err)

	pathType := networkingv1.PathTypePrefix
	_, err = cs.NetworkingV1().Ingresses(ns).Create(ctx, &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{Name: "web"},
		Spec: networkingv1.IngressSpec{
			IngressClassName: strp("ksm-nginx"),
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
	_, err = cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "ksm-fast"},
		Provisioner: "local.csi.rustkube.io",
	}, metav1.CreateOptions{})
	must(t, "storageclass", err)

	pv, err := core.PersistentVolumes().Create(ctx, &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-pv-1"},
		Spec: corev1.PersistentVolumeSpec{
			Capacity:                      corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			AccessModes:                   []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
			StorageClassName:              "ksm-fast",
			PersistentVolumeSource:        corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/srv/ksm-pv-1"}},
			ClaimRef:                      &corev1.ObjectReference{Kind: "PersistentVolumeClaim", Namespace: ns, Name: "data"},
		},
	}, metav1.CreateOptions{})
	must(t, "persistentvolume", err)
	pv.Status = corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound, LastPhaseTransitionTime: &seedTime}
	_, err = core.PersistentVolumes().UpdateStatus(ctx, pv, metav1.UpdateOptions{})
	must(t, "persistentvolume status", err)

	pvc, err := core.PersistentVolumeClaims(ns).Create(ctx, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "data"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes:      []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			StorageClassName: strp("ksm-fast"),
			VolumeName:       "ksm-pv-1",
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
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-va-1"},
		Spec: storagev1.VolumeAttachmentSpec{
			Attacher: "local.csi.rustkube.io", NodeName: "ksm-node-1",
			Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: strp("ksm-pv-1")},
		},
	}, metav1.CreateOptions{})
	must(t, "volumeattachment", err)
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

	// --- certificates.k8s.io/v1.
	csr, err := cs.CertificatesV1().CertificateSigningRequests().Create(ctx, &certificatesv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-csr-1"},
		Spec: certificatesv1.CertificateSigningRequestSpec{
			Request:    []byte("-----BEGIN CERTIFICATE REQUEST-----\nTUlJQmtzZWVk\n-----END CERTIFICATE REQUEST-----\n"),
			SignerName: "kubernetes.io/kube-apiserver-client",
			Usages:     []certificatesv1.KeyUsage{certificatesv1.UsageClientAuth},
		},
	}, metav1.CreateOptions{})
	must(t, "certificatesigningrequest", err)
	csr.Status = certificatesv1.CertificateSigningRequestStatus{
		Conditions: []certificatesv1.CertificateSigningRequestCondition{{
			Type: certificatesv1.CertificateApproved, Status: corev1.ConditionTrue, Reason: "KSMTest", LastUpdateTime: seedTime, LastTransitionTime: seedTime,
		}},
		Certificate: []byte("-----BEGIN CERTIFICATE-----\nTUlJQ2tzbQ==\n-----END CERTIFICATE-----\n"),
	}
	_, err = cs.CertificatesV1().CertificateSigningRequests().UpdateStatus(ctx, csr, metav1.UpdateOptions{})
	must(t, "certificatesigningrequest status", err)

	// --- admissionregistration.k8s.io/v1 (storage only: nothing points at
	// a live webhook endpoint and every policy binding targets a
	// non-existent resource, so admission is unaffected).
	sideEffects := admissionregistrationv1.SideEffectClassNone
	webhookRules := []admissionregistrationv1.RuleWithOperations{{
		Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
		Rule:       admissionregistrationv1.Rule{APIGroups: []string{"ksm.example.com"}, APIVersions: []string{"v1"}, Resources: []string{"gadgets"}},
	}}
	svcRef := func() admissionregistrationv1.WebhookClientConfig {
		return admissionregistrationv1.WebhookClientConfig{Service: &admissionregistrationv1.ServiceReference{Namespace: ns, Name: "web", Path: strp("/validate")}}
	}
	_, err = cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-vwc"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{{
			Name: "vgadget.ksm.example.com", ClientConfig: svcRef(), Rules: webhookRules,
			SideEffects: &sideEffects, AdmissionReviewVersions: []string{"v1"},
		}},
	}, metav1.CreateOptions{})
	must(t, "validatingwebhookconfiguration", err)
	_, err = cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Create(ctx, &admissionregistrationv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-mwc"},
		Webhooks: []admissionregistrationv1.MutatingWebhook{{
			Name: "mgadget.ksm.example.com", ClientConfig: svcRef(), Rules: webhookRules,
			SideEffects: &sideEffects, AdmissionReviewVersions: []string{"v1"},
		}},
	}, metav1.CreateOptions{})
	must(t, "mutatingwebhookconfiguration", err)

	match := &admissionregistrationv1.MatchResources{ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
		RuleWithOperations: webhookRules[0],
	}}}
	_, err = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-vap"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			MatchConstraints: match,
			Validations:      []admissionregistrationv1.Validation{{Expression: "object.metadata.name != 'forbidden'"}},
		},
	}, metav1.CreateOptions{})
	must(t, "validatingadmissionpolicy", err)
	_, err = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-vapb"},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "ksm-vap", ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}, metav1.CreateOptions{})
	must(t, "validatingadmissionpolicybinding", err)
	_, err = cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Create(ctx, &admissionregistrationv1.MutatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-map"},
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
	_, err = cs.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().Create(ctx, &admissionregistrationv1.MutatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "ksm-mapb"},
		Spec:       admissionregistrationv1.MutatingAdmissionPolicyBindingSpec{PolicyName: "ksm-map"},
	}, metav1.CreateOptions{})
	must(t, "mutatingadmissionpolicybinding", err)
}
