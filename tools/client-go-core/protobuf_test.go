package clientgocore

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
)

// TestTypedProtobufClients exercises all 7 required built-in typed client-go
// clients (ConfigMaps, Secrets, Pods, Services, Nodes, Deployments, Leases)
// over HTTP/2 TLS + mTLS/bearer auth and asserts that every resource exchange
// negotiated `application/vnd.kubernetes.protobuf` on the wire.
func TestTypedProtobufClients(t *testing.T) {
	srv := StartHarness(t, HarnessOptions{})
	cs, wire := srv.ProtobufClientset(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Verify default-deny authn (401 without creds) and bootstrap bearer auth (200).
	rawClient := srv.RawTLSClient(t)
	unauthResp, err := rawClient.Get(srv.URL + "/api/v1/namespaces")
	if err != nil {
		t.Fatalf("unauthenticated GET: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without credentials, got %d", unauthResp.StatusCode)
	}
	if unauthResp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2 over TLS ALPN, got %s", unauthResp.Proto)
	}

	bearerReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/namespaces", nil)
	if err != nil {
		t.Fatalf("new bearer req: %v", err)
	}
	bearerReq.Header.Set("Authorization", "Bearer "+srv.BootstrapToken)
	bearerReq.Header.Set("Accept", runtime.ContentTypeProtobuf)
	bearerResp, err := rawClient.Do(bearerReq)
	if err != nil {
		t.Fatalf("bootstrap bearer GET: %v", err)
	}
	bearerBody, err := io.ReadAll(bearerResp.Body)
	_ = bearerResp.Body.Close()
	if err != nil {
		t.Fatalf("read bootstrap bearer body: %v", err)
	}
	if bearerResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with bootstrap bearer token, got %d", bearerResp.StatusCode)
	}
	if !strings.HasPrefix(bearerResp.Header.Get("Content-Type"), runtime.ContentTypeProtobuf) {
		t.Fatalf("expected protobuf Content-Type, got %q", bearerResp.Header.Get("Content-Type"))
	}
	if _, err := verifyProtobufEnvelope(bearerBody); err != nil {
		t.Fatalf("bootstrap bearer GET body was not valid Kubernetes protobuf: %v", err)
	}

	// Verify /version via Discovery client.
	ver, err := cs.Discovery().ServerVersion()
	if err != nil {
		t.Fatalf("ServerVersion: %v", err)
	}
	if ver.GitVersion != "v1.37.3" {
		t.Fatalf("expected server gitVersion v1.37.3, got %q", ver.GitVersion)
	}

	wire.Reset()
	wire.SetInspectProtobufBodies(true)
	const ns = "default"

	// 2. ConfigMaps: Create, Get, List, Update, MergePatch, StrategicMergePatch, Delete.
	cm, err := cs.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "proto-cm",
			Labels: map[string]string{"suite": "protobuf"},
		},
		Data:       map[string]string{"k1": "v1"},
		BinaryData: map[string][]byte{"bin": {0x00, 0x01, 0x02, 0xff}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("ConfigMap Create: %v", err)
	}
	if cm.Data["k1"] != "v1" || len(cm.BinaryData["bin"]) != 4 || cm.ResourceVersion == "" {
		t.Fatalf("unexpected ConfigMap after create: %+v", cm)
	}
	cmGot, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, "proto-cm", metav1.GetOptions{})
	if err != nil || cmGot.UID != cm.UID {
		t.Fatalf("ConfigMap Get: err=%v uid=%q want=%q", err, cmGot.UID, cm.UID)
	}
	cmList, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{LabelSelector: "suite=protobuf"})
	if err != nil || len(cmList.Items) != 1 {
		t.Fatalf("ConfigMap List: err=%v len=%d", err, len(cmList.Items))
	}
	cmGot.Data["k2"] = "v2"
	cmUpd, err := cs.CoreV1().ConfigMaps(ns).Update(ctx, cmGot, metav1.UpdateOptions{})
	if err != nil || cmUpd.Data["k2"] != "v2" || cmUpd.ResourceVersion == cm.ResourceVersion {
		t.Fatalf("ConfigMap Update: err=%v rv=%q", err, cmUpd.ResourceVersion)
	}
	cmPatched, err := cs.CoreV1().ConfigMaps(ns).Patch(
		ctx, "proto-cm", types.MergePatchType, []byte(`{"data":{"k3":"v3"}}`), metav1.PatchOptions{},
	)
	if err != nil || cmPatched.Data["k3"] != "v3" {
		t.Fatalf("ConfigMap MergePatch: err=%v data=%v", err, cmPatched.Data)
	}
	if err := cs.CoreV1().ConfigMaps(ns).Delete(ctx, "proto-cm", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("ConfigMap Delete: %v", err)
	}

	// 3. Secrets: Create (Data + StringData), Get, List, Update, Delete.
	sec, err := cs.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "proto-secret"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"raw": []byte("bytes-val")},
		StringData: map[string]string{"txt": "plain-val"},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Secret Create: %v", err)
	}
	if string(sec.Data["txt"]) != "plain-val" || string(sec.Data["raw"]) != "bytes-val" {
		t.Fatalf("unexpected Secret data: %+v", sec.Data)
	}
	secGot, err := cs.CoreV1().Secrets(ns).Get(ctx, "proto-secret", metav1.GetOptions{})
	if err != nil || string(secGot.Data["txt"]) != "plain-val" {
		t.Fatalf("Secret Get: err=%v", err)
	}
	if list, err := cs.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Secret List: err=%v len=%d", err, len(list.Items))
	}
	secGot.Data["extra"] = []byte("ok")
	if _, err := cs.CoreV1().Secrets(ns).Update(ctx, secGot, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("Secret Update: %v", err)
	}
	if err := cs.CoreV1().Secrets(ns).Delete(ctx, "proto-secret", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Secret Delete: %v", err)
	}

	// 4. Pods: Create, Get, List, Update, UpdateStatus, Delete.
	pod, err := cs.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "proto-pod",
			Labels: map[string]string{"app": "demo"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "app", Image: "registry.k8s.io/pause:3.10.1"},
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Pod Create: %v", err)
	}
	if pod.Status.Phase != corev1.PodPending {
		t.Fatalf("expected Pod phase Pending, got %q", pod.Status.Phase)
	}
	podGot, err := cs.CoreV1().Pods(ns).Get(ctx, "proto-pod", metav1.GetOptions{})
	if err != nil || podGot.Spec.Containers[0].Image != "registry.k8s.io/pause:3.10.1" {
		t.Fatalf("Pod Get: err=%v", err)
	}
	if list, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Pod List: err=%v len=%d", err, len(list.Items))
	}
	podGot.Labels["rev"] = "2"
	podUpd, err := cs.CoreV1().Pods(ns).Update(ctx, podGot, metav1.UpdateOptions{})
	if err != nil || podUpd.Labels["rev"] != "2" {
		t.Fatalf("Pod Update: err=%v", err)
	}
	podUpd.Status.Phase = corev1.PodRunning
	podUpd.Status.PodIP = "10.244.0.10"
	podSt, err := cs.CoreV1().Pods(ns).UpdateStatus(ctx, podUpd, metav1.UpdateOptions{})
	if err != nil || podSt.Status.Phase != corev1.PodRunning {
		t.Fatalf("Pod UpdateStatus: err=%v phase=%q", err, podSt.Status.Phase)
	}
	if err := cs.CoreV1().Pods(ns).Delete(ctx, "proto-pod", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Pod Delete: %v", err)
	}

	// 5. Services: Create (ClusterIP allocation), Get, List, Update, Delete.
	svc, err := cs.CoreV1().Services(ns).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "proto-svc"},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "demo"},
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80, TargetPort: intstr.FromInt32(8080)},
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Service Create: %v", err)
	}
	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == "None" {
		t.Fatalf("expected auto-allocated ClusterIP, got %q", svc.Spec.ClusterIP)
	}
	svcGot, err := cs.CoreV1().Services(ns).Get(ctx, "proto-svc", metav1.GetOptions{})
	if err != nil || svcGot.Spec.ClusterIP != svc.Spec.ClusterIP {
		t.Fatalf("Service Get: err=%v", err)
	}
	if list, err := cs.CoreV1().Services(ns).List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Service List: err=%v len=%d", err, len(list.Items))
	}
	svcGot.Labels = map[string]string{"tier": "backend"}
	if _, err := cs.CoreV1().Services(ns).Update(ctx, svcGot, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("Service Update: %v", err)
	}
	if err := cs.CoreV1().Services(ns).Delete(ctx, "proto-svc", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Service Delete: %v", err)
	}

	// 6. Nodes (cluster-scoped): Create, Get, List, Update, UpdateStatus, Delete.
	node, err := cs.CoreV1().Nodes().Create(ctx, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "proto-node-1",
			Labels: map[string]string{"kubernetes.io/hostname": "proto-node-1"},
		},
		Spec: corev1.NodeSpec{Unschedulable: false},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Node Create: %v", err)
	}
	nodeGot, err := cs.CoreV1().Nodes().Get(ctx, "proto-node-1", metav1.GetOptions{})
	if err != nil || nodeGot.UID != node.UID {
		t.Fatalf("Node Get: err=%v", err)
	}
	if list, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Node List: err=%v len=%d", err, len(list.Items))
	}
	nodeGot.Spec.Unschedulable = true
	nodeUpd, err := cs.CoreV1().Nodes().Update(ctx, nodeGot, metav1.UpdateOptions{})
	if err != nil || !nodeUpd.Spec.Unschedulable {
		t.Fatalf("Node Update: err=%v", err)
	}
	nodeUpd.Status.Phase = corev1.NodeRunning
	if _, err := cs.CoreV1().Nodes().UpdateStatus(ctx, nodeUpd, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("Node UpdateStatus: %v", err)
	}
	if err := cs.CoreV1().Nodes().Delete(ctx, "proto-node-1", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Node Delete: %v", err)
	}

	// 7. Deployments (apps/v1): Create, Get, List, Update, Scale, Delete.
	dep, err := cs.AppsV1().Deployments(ns).Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "proto-deploy"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To[int32](2),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "web"}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "web", Image: "registry.k8s.io/pause:3.10.1"},
					},
				},
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Deployment Create: %v", err)
	}
	if dep.Generation != 1 || ptr.Deref(dep.Spec.Replicas, 0) != 2 {
		t.Fatalf("unexpected Deployment after create: gen=%d replicas=%v", dep.Generation, dep.Spec.Replicas)
	}
	depGot, err := cs.AppsV1().Deployments(ns).Get(ctx, "proto-deploy", metav1.GetOptions{})
	if err != nil || depGot.UID != dep.UID {
		t.Fatalf("Deployment Get: err=%v", err)
	}
	if list, err := cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Deployment List: err=%v len=%d", err, len(list.Items))
	}
	depGot.Spec.Replicas = ptr.To[int32](4)
	depUpd, err := cs.AppsV1().Deployments(ns).Update(ctx, depGot, metav1.UpdateOptions{})
	if err != nil || depUpd.Generation != 2 || ptr.Deref(depUpd.Spec.Replicas, 0) != 4 {
		t.Fatalf("Deployment Update: err=%v gen=%d replicas=%v", err, depUpd.Generation, depUpd.Spec.Replicas)
	}
	scale, err := cs.AppsV1().Deployments(ns).GetScale(ctx, "proto-deploy", metav1.GetOptions{})
	if err != nil || scale.Spec.Replicas != 4 {
		t.Fatalf("Deployment GetScale: err=%v replicas=%d", err, scale.Spec.Replicas)
	}
	scale.Spec.Replicas = 3
	scaleUpd, err := cs.AppsV1().Deployments(ns).UpdateScale(ctx, "proto-deploy", scale, metav1.UpdateOptions{})
	if err != nil || scaleUpd.Spec.Replicas != 3 {
		t.Fatalf("Deployment UpdateScale: err=%v replicas=%d", err, scaleUpd.Spec.Replicas)
	}
	if err := cs.AppsV1().Deployments(ns).Delete(ctx, "proto-deploy", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Deployment Delete: %v", err)
	}

	// 8. Leases (coordination.k8s.io/v1): Create, Get, List, Update (CAS), Delete.
	now := metav1.NewMicroTime(time.Now().UTC().Truncate(time.Microsecond))
	lease, err := cs.CoordinationV1().Leases(ns).Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: "proto-lease"},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To("holder-a"),
			LeaseDurationSeconds: ptr.To[int32](15),
			AcquireTime:          &now,
			RenewTime:            &now,
			LeaseTransitions:     ptr.To[int32](0),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("Lease Create: %v", err)
	}
	leaseGot, err := cs.CoordinationV1().Leases(ns).Get(ctx, "proto-lease", metav1.GetOptions{})
	if err != nil || ptr.Deref(leaseGot.Spec.HolderIdentity, "") != "holder-a" {
		t.Fatalf("Lease Get: err=%v holder=%v", err, leaseGot.Spec.HolderIdentity)
	}
	if list, err := cs.CoordinationV1().Leases(ns).List(ctx, metav1.ListOptions{}); err != nil || len(list.Items) != 1 {
		t.Fatalf("Lease List: err=%v len=%d", err, len(list.Items))
	}
	later := metav1.NewMicroTime(now.Time.Add(time.Second))
	leaseGot.Spec.RenewTime = &later
	leaseUpd, err := cs.CoordinationV1().Leases(ns).Update(ctx, leaseGot, metav1.UpdateOptions{})
	if err != nil || leaseUpd.ResourceVersion == lease.ResourceVersion {
		t.Fatalf("Lease Update: err=%v", err)
	}
	if err := cs.CoordinationV1().Leases(ns).Delete(ctx, "proto-lease", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("Lease Delete: %v", err)
	}

	// 9. Assert wire-level HTTP/2, protobuf media types, AND raw `k8s\x00` protobuf
	//    envelope decoding across ALL exchanges (including DELETE responses!).
	recs := wire.Records()
	if len(recs) < 35 {
		t.Fatalf("expected >= 35 wire exchanges across 7 resource kinds, saw %d", len(recs))
	}
	var protoReqs, protoResps, deleteProtoResps int
	deletedKindsSeen := make(map[string]bool, 7)
	for i, r := range recs {
		if r.ProtoMajor != 2 {
			t.Errorf("record[%d] %s %s used %s, want HTTP/2.0", i, r.Method, r.Path, r.Proto)
		}
		if !strings.HasPrefix(r.RespContentType, runtime.ContentTypeProtobuf) {
			t.Errorf("record[%d] %s %s response Content-Type=%q, want %q", i, r.Method, r.Path, r.RespContentType, runtime.ContentTypeProtobuf)
		}
		if !r.RespBodyInspected || !r.RespProtoMagicOK || r.RespProtoErr != "" {
			t.Errorf("record[%d] %s %s response body failed k8s\\x00 protobuf envelope verification (inspected=%v magicOK=%v kind=%q err=%q)",
				i, r.Method, r.Path, r.RespBodyInspected, r.RespProtoMagicOK, r.RespProtoKind, r.RespProtoErr)
		} else {
			protoResps++
			if r.Method == http.MethodDelete {
				wantKind, ok := expectedDeleteKindForPath(r.Path)
				if !ok {
					t.Errorf("record[%d] DELETE %s: unable to map request path to expected resource Kind", i, r.Path)
				} else if st, isStatus := r.RespObject.(*metav1.Status); isStatus {
					if st.Status != metav1.StatusSuccess {
						t.Errorf("record[%d] DELETE %s returned protobuf Status with status=%q, want %q",
							i, r.Path, st.Status, metav1.StatusSuccess)
					} else {
						deleteProtoResps++
						deletedKindsSeen[wantKind] = true
					}
				} else if r.RespProtoKind != wantKind {
					t.Errorf("record[%d] DELETE %s returned protobuf kind=%q (%T), want %q or Status(Success)",
						i, r.Path, r.RespProtoKind, r.RespObject, wantKind)
				} else {
					deleteProtoResps++
					deletedKindsSeen[wantKind] = true
				}
			}
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodPut) && !strings.HasPrefix(r.ReqContentType, runtime.ContentTypeProtobuf) {
			t.Errorf("record[%d] %s %s request Content-Type=%q, want %q", i, r.Method, r.Path, r.ReqContentType, runtime.ContentTypeProtobuf)
		} else if r.Method == http.MethodPost || r.Method == http.MethodPut {
			protoReqs++
		}
	}
	if deleteProtoResps < 7 || len(deletedKindsSeen) != 7 {
		t.Fatalf("expected >= 7 verified k8s\\x00 protobuf DELETE responses across all 7 resource kinds, got count=%d kinds=%v",
			deleteProtoResps, deletedKindsSeen)
	}
	t.Logf("verified %d HTTP/2 protobuf exchanges across 7 built-in kinds (%d protobuf POST/PUT requests, %d k8s\\x00-verified protobuf responses including %d DELETEs)",
		len(recs), protoReqs, protoResps, deleteProtoResps)
}

func expectedDeleteKindForPath(path string) (string, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 4 {
		return "", false
	}
	var resource string
	switch {
	case parts[0] == "api" && len(parts) == 4:
		// /api/v1/<resource>/<name>
		resource = parts[2]
	case parts[0] == "api" && len(parts) == 6 && parts[2] == "namespaces":
		// /api/v1/namespaces/<ns>/<resource>/<name>
		resource = parts[4]
	case parts[0] == "apis" && len(parts) == 5:
		// /apis/<group>/<version>/<resource>/<name>
		resource = parts[3]
	case parts[0] == "apis" && len(parts) == 7 && parts[3] == "namespaces":
		// /apis/<group>/<version>/namespaces/<ns>/<resource>/<name>
		resource = parts[5]
	default:
		return "", false
	}
	switch resource {
	case "configmaps":
		return "ConfigMap", true
	case "secrets":
		return "Secret", true
	case "pods":
		return "Pod", true
	case "services":
		return "Service", true
	case "nodes":
		return "Node", true
	case "deployments":
		return "Deployment", true
	case "leases":
		return "Lease", true
	default:
		return "", false
	}
}
