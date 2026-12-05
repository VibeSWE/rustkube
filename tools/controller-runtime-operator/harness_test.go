// Package operator implements the Phase-2 RustKube build-graph test gate
// `test-controller-runtime-operator`: a real kubebuilder /
// `sigs.k8s.io/controller-runtime` Go operator and dynamic/metadata client suite
// running against a live `rk-apiserver` + `rk-controller-manager` harness over
// TLS/mTLS.
package operator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiextensionsclient "k8s.io/apiextensions-apiserver/pkg/client/clientset/clientset"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	widgetv1 "rustkube.dev/tools/controller-runtime-operator/api/v1"
	widgetv1alpha1 "rustkube.dev/tools/controller-runtime-operator/api/v1alpha1"
	"rustkube.dev/tools/controller-runtime-operator/webhooks"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

// HarnessServer manages one ephemeral live `rk-apiserver` + `rk-controller-manager`
// subprocess with CRDs, admission/conversion webhooks, and GC enabled.
type HarnessServer struct {
	URL                string
	AdminURL           string
	Kubeconfig         string
	BootstrapToken     string
	WebhookClientCAPEM string

	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan error
}

type readyPayload struct {
	URL                string `json:"url"`
	AdminURL           string `json:"admin_url"`
	Kubeconfig         string `json:"kubeconfig"`
	BootstrapToken     string `json:"bootstrap_token"`
	WebhookClientCAPEM string `json:"webhook_client_ca_pem"`
}

func resolveHarnessBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("RK_APISERVER_HARNESS_BIN"); p != "" {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("RK_APISERVER_HARNESS_BIN=%q not accessible: %v", p, err)
		}
		return p
	}
	targetDir := os.Getenv("CARGO_TARGET_DIR")
	if targetDir == "" {
		targetDir = filepath.Join("..", "..", "target")
	}
	candidates := []string{
		filepath.Join(targetDir, "release", "examples", "client_go_harness"),
		filepath.Join(targetDir, "debug", "examples", "client_go_harness"),
	}
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			return abs
		}
	}
	t.Fatalf("could not find client_go_harness binary; build with `cargo build -p rk-apiserver --example client_go_harness` or set RK_APISERVER_HARNESS_BIN")
	return ""
}

// HarnessOptions selects which optional `client_go_harness` features to enable.
type HarnessOptions struct {
	// EnableWebhooks passes `--enable-webhooks` (admission/conversion webhook
	// client certs plus the loopback `/webhooks/{mutating,validating}` routes).
	EnableWebhooks bool
	// EnableControllers passes `--enable-controllers` (rk-controller-manager incl. GC).
	EnableControllers bool
}

// StartHarness launches a live `rk-apiserver` instance with CRDs, mTLS webhooks,
// and `rk-controller-manager` (including GC) enabled.
func StartHarness(t *testing.T) *HarnessServer {
	t.Helper()
	return StartHarnessWithOptions(t, HarnessOptions{EnableWebhooks: true, EnableControllers: true})
}

// StartHarnessWithOptions launches a live `rk-apiserver` instance with CRDs and
// the selected optional features. Teardown fails the test if the harness does
// not exit cleanly (status 0) after `POST /shutdown`, or has to be SIGKILLed.
func StartHarnessWithOptions(t *testing.T, opts HarnessOptions) *HarnessServer {
	t.Helper()
	bin := resolveHarnessBinary(t)
	tmpDir := t.TempDir()
	kubeconfigPath := filepath.Join(tmpDir, "admin.kubeconfig")

	args := []string{
		"--kubeconfig", kubeconfigPath,
		"--enable-crds",
	}
	if opts.EnableWebhooks {
		args = append(args, "--enable-webhooks")
	}
	if opts.EnableControllers {
		args = append(args, "--enable-controllers")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("stdout pipe: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatalf("stderr pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", bin, err)
	}

	var stderrBuf strings.Builder
	var stderrMu sync.Mutex
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			stderrMu.Lock()
			stderrBuf.WriteString(sc.Text())
			stderrBuf.WriteByte('\n')
			stderrMu.Unlock()
		}
	}()

	readyCh := make(chan readyPayload, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		// READY line includes webhook_client_ca_pem; allow generous line buffer.
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if raw, ok := strings.CutPrefix(line, "READY "); ok {
				var p readyPayload
				if err := json.Unmarshal([]byte(raw), &p); err != nil {
					errCh <- fmt.Errorf("parse READY payload %q: %w", raw, err)
					return
				}
				readyCh <- p
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- fmt.Errorf("read harness stdout: %w", err)
			return
		}
		errCh <- fmt.Errorf("harness exited before printing READY")
	}()

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var ready readyPayload
	select {
	case ready = <-readyCh:
	case err := <-errCh:
		cancel()
		<-done
		<-stderrDone
		stderrMu.Lock()
		se := stderrBuf.String()
		stderrMu.Unlock()
		t.Fatalf("harness failed to start: %v\nstderr:\n%s", err, se)
	case <-time.After(20 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for rk-apiserver harness READY line")
	}

	if opts.EnableWebhooks && strings.TrimSpace(ready.WebhookClientCAPEM) == "" {
		cancel()
		<-done
		t.Fatalf("harness READY payload missing webhook_client_ca_pem")
	}

	srv := &HarnessServer{
		URL:                ready.URL,
		AdminURL:           ready.AdminURL,
		Kubeconfig:         ready.Kubeconfig,
		BootstrapToken:     ready.BootstrapToken,
		WebhookClientCAPEM: ready.WebhookClientCAPEM,
		cmd:                cmd,
		cancel:             cancel,
		done:               done,
	}

	t.Cleanup(func() {
		harnessStderr := func() string {
			stderrMu.Lock()
			defer stderrMu.Unlock()
			return stderrBuf.String()
		}
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer reqCancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.AdminURL+"/shutdown", nil)
		if err != nil {
			t.Errorf("build harness POST /shutdown request: %v", err)
		} else if resp, err := http.DefaultClient.Do(req); err != nil {
			t.Errorf("harness POST /shutdown failed: %v", err)
		} else {
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("harness POST /shutdown returned %d", resp.StatusCode)
			}
		}
		select {
		case err := <-srv.done:
			<-stderrDone
			if err != nil {
				t.Errorf("harness did not exit cleanly after /shutdown (want exit status 0): %v\nstderr:\n%s", err, harnessStderr())
			}
		case <-time.After(10 * time.Second):
			srv.cancel() // exec.CommandContext -> SIGKILL
			err := <-srv.done
			<-stderrDone
			t.Errorf("harness did not exit within 10s of /shutdown and had to be SIGKILLed (wait err: %v)\nstderr:\n%s", err, harnessStderr())
		}
		srv.cancel()
	})

	return srv
}

// RESTConfig builds a high-throughput `*rest.Config` from the generated kubeconfig.
func (s *HarnessServer) RESTConfig(t *testing.T) *rest.Config {
	t.Helper()
	cfg, err := clientcmd.BuildConfigFromFlags("", s.Kubeconfig)
	if err != nil {
		t.Fatalf("load kubeconfig %s: %v", s.Kubeconfig, err)
	}
	cfg.QPS = 1000
	cfg.Burst = 2000
	return cfg
}

// InstallMutatingWebhooks installs MutatingWebhookConfigurations on the live harness.
func (s *HarnessServer) InstallMutatingWebhooks(t *testing.T, cfgs ...admissionregistrationv1.MutatingWebhookConfiguration) {
	t.Helper()
	s.postAdminJSON(t, "/webhooks/mutating", cfgs)
}

// InstallValidatingWebhooks installs ValidatingWebhookConfigurations on the live harness.
func (s *HarnessServer) InstallValidatingWebhooks(t *testing.T, cfgs ...admissionregistrationv1.ValidatingWebhookConfiguration) {
	t.Helper()
	s.postAdminJSON(t, "/webhooks/validating", cfgs)
}

// ObservedRequest mirrors one request entry from `GET <admin_url>/requests`.
type ObservedRequest struct {
	Method      string `json:"method"`
	Target      string `json:"target"`
	Accept      string `json:"accept"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
}

// ObservedRequests returns the apiserver harness request log snapshot.
func (s *HarnessServer) ObservedRequests(t *testing.T) []ObservedRequest {
	t.Helper()
	resp, err := http.Get(s.AdminURL + "/requests")
	if err != nil {
		t.Fatalf("GET /requests: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET /requests returned %d: %s", resp.StatusCode, string(b))
	}
	var out []ObservedRequest
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /requests: %v", err)
	}
	return out
}

func (s *HarnessServer) postAdminJSON(t *testing.T, path string, payload any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal admin payload for %s: %v", path, err)
	}
	resp, err := http.Post(s.AdminURL+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s returned %d: %s", path, resp.StatusCode, string(body))
	}
}

func buildOperatorScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatalf("add client-go scheme: %v", err)
	}
	if err := apiextensionsv1.AddToScheme(s); err != nil {
		t.Fatalf("add apiextensions scheme: %v", err)
	}
	if err := widgetv1.AddToScheme(s); err != nil {
		t.Fatalf("add widget v1 scheme: %v", err)
	}
	if err := widgetv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("add widget v1alpha1 scheme: %v", err)
	}
	return s
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free localhost port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// generateWebhookTLS generates a self-signed webhook CA and localhost server
// certificate, writes tls.crt, tls.key, and client-ca.crt into a temp dir,
// and returns (certDir, webhookCABundlePEM).
func generateWebhookTLS(t *testing.T, apiserverClientCAPEM string) (string, []byte) {
	t.Helper()
	now := time.Now().Add(-time.Minute)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate webhook CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "widget-webhook-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create webhook CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse webhook CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate webhook server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now,
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create webhook server cert: %v", err)
	}
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal webhook server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})

	certDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(certDir, "tls.crt"), srvPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "tls.key"), srvKeyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "client-ca.crt"), []byte(apiserverClientCAPEM), 0o600); err != nil {
		t.Fatalf("write client-ca.crt: %v", err)
	}
	return certDir, caPEM
}

func int64Ptr(v int64) *int64 { return &v }
func int32Ptr(v int32) *int32 { return &v }

func widgetCRD(convertURL string, caBundle []byte) *apiextensionsv1.CustomResourceDefinition {
	conditionsSchema := apiextensionsv1.JSONSchemaProps{
		Type: "array",
		Items: &apiextensionsv1.JSONSchemaPropsOrArray{
			Schema: &apiextensionsv1.JSONSchemaProps{
				Type: "object",
				Properties: map[string]apiextensionsv1.JSONSchemaProps{
					"type":               {Type: "string"},
					"status":             {Type: "string"},
					"observedGeneration": {Type: "integer", Format: "int64"},
					"lastTransitionTime": {Type: "string", Format: "date-time"},
					"reason":             {Type: "string"},
					"message":            {Type: "string"},
				},
			},
		},
	}
	statusSchema := apiextensionsv1.JSONSchemaProps{
		Type: "object",
		Properties: map[string]apiextensionsv1.JSONSchemaProps{
			"ready":              {Type: "boolean"},
			"observedGeneration": {Type: "integer", Format: "int64"},
			"replicas":           {Type: "integer", Format: "int32"},
			"childCount":         {Type: "integer", Format: "int32"},
			"phase":              {Type: "string"},
			"conditions":         conditionsSchema,
		},
	}
	v1Schema := &apiextensionsv1.CustomResourceValidation{
		OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
			Type: "object",
			Properties: map[string]apiextensionsv1.JSONSchemaProps{
				"spec": {
					Type: "object",
					Properties: map[string]apiextensionsv1.JSONSchemaProps{
						"title":    {Type: "string"},
						"replicas": {Type: "integer", Format: "int32"},
						"tier":     {Type: "string"},
						"message":  {Type: "string"},
					},
				},
				"status": statusSchema,
			},
		},
	}
	v1alpha1Schema := &apiextensionsv1.CustomResourceValidation{
		OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
			Type: "object",
			Properties: map[string]apiextensionsv1.JSONSchemaProps{
				"spec": {
					Type: "object",
					Properties: map[string]apiextensionsv1.JSONSchemaProps{
						"displayName": {Type: "string"},
						"size":        {Type: "integer", Format: "int32"},
						"tier":        {Type: "string"},
						"message":     {Type: "string"},
					},
				},
				"status": statusSchema,
			},
		},
	}
	scaleStatusPath := ".status.replicas"
	subresources := &apiextensionsv1.CustomResourceSubresources{
		Status: &apiextensionsv1.CustomResourceSubresourceStatus{},
		Scale: &apiextensionsv1.CustomResourceSubresourceScale{
			SpecReplicasPath:   ".spec.replicas",
			StatusReplicasPath: scaleStatusPath,
		},
	}
	v1Columns := []apiextensionsv1.CustomResourceColumnDefinition{
		{Name: "Title", Type: "string", JSONPath: ".spec.title"},
		{Name: "Tier", Type: "string", JSONPath: ".spec.tier"},
		{Name: "Replicas", Type: "integer", JSONPath: ".spec.replicas"},
		{Name: "Phase", Type: "string", JSONPath: ".status.phase"},
		{Name: "Ready", Type: "boolean", JSONPath: ".status.ready"},
	}
	v1alpha1Columns := []apiextensionsv1.CustomResourceColumnDefinition{
		{Name: "DisplayName", Type: "string", JSONPath: ".spec.displayName"},
		{Name: "Size", Type: "integer", JSONPath: ".spec.size"},
		{Name: "Tier", Type: "string", JSONPath: ".spec.tier"},
	}

	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "widgets.example.rustkube.io",
		},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "example.rustkube.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:     "widgets",
				Singular:   "widget",
				Kind:       "Widget",
				ListKind:   "WidgetList",
				ShortNames: []string{"wdg"},
			},
			Conversion: &apiextensionsv1.CustomResourceConversion{
				Strategy: apiextensionsv1.WebhookConverter,
				Webhook: &apiextensionsv1.WebhookConversion{
					ClientConfig: &apiextensionsv1.WebhookClientConfig{
						URL:      &convertURL,
						CABundle: caBundle,
					},
					ConversionReviewVersions: []string{"v1"},
				},
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
				{
					Name:                     "v1",
					Served:                   true,
					Storage:                  true,
					Schema:                   v1Schema,
					Subresources:             subresources,
					AdditionalPrinterColumns: v1Columns,
				},
				{
					Name:                     "v1alpha1",
					Served:                   true,
					Storage:                  false,
					Schema:                   v1alpha1Schema,
					Subresources:             &apiextensionsv1.CustomResourceSubresources{Status: &apiextensionsv1.CustomResourceSubresourceStatus{}},
					AdditionalPrinterColumns: v1alpha1Columns,
				},
			},
		},
	}
}

func widgetChildCRD() *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "widgetchildren.example.rustkube.io",
		},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "example.rustkube.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:   "widgetchildren",
				Singular: "widgetchild",
				Kind:     "WidgetChild",
				ListKind: "WidgetChildList",
			},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{
				{
					Name:    "v1",
					Served:  true,
					Storage: true,
					Schema: &apiextensionsv1.CustomResourceValidation{
						OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
							Type: "object",
							Properties: map[string]apiextensionsv1.JSONSchemaProps{
								"spec": {
									Type: "object",
									Properties: map[string]apiextensionsv1.JSONSchemaProps{
										"parentName": {Type: "string"},
										"payload":    {Type: "string"},
									},
								},
								"status": {
									Type: "object",
									Properties: map[string]apiextensionsv1.JSONSchemaProps{
										"synced": {Type: "boolean"},
									},
								},
							},
						},
					},
					Subresources: &apiextensionsv1.CustomResourceSubresources{
						Status: &apiextensionsv1.CustomResourceSubresourceStatus{},
					},
				},
			},
		},
	}
}

func installCRDs(ctx context.Context, t *testing.T, cfg *rest.Config, convertURL string, caBundle []byte) {
	t.Helper()
	extClient, err := apiextensionsclient.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("build apiextensions client: %v", err)
	}
	crds := []*apiextensionsv1.CustomResourceDefinition{
		widgetCRD(convertURL, caBundle),
		widgetChildCRD(),
	}
	for _, crd := range crds {
		if _, err := extClient.ApiextensionsV1().CustomResourceDefinitions().Create(ctx, crd, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create CRD %s: %v", crd.Name, err)
		}
	}
	for _, crd := range crds {
		if err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
			got, err := extClient.ApiextensionsV1().CustomResourceDefinitions().Get(ctx, crd.Name, metav1.GetOptions{})
			if err != nil {
				return false, err
			}
			for _, c := range got.Status.Conditions {
				if c.Type == apiextensionsv1.Established && c.Status == apiextensionsv1.ConditionTrue {
					return true, nil
				}
			}
			return false, nil
		}); err != nil {
			t.Fatalf("wait for CRD %s Established: %v", crd.Name, err)
		}
	}
}

func installAdmissionWebhooks(t *testing.T, srv *HarnessServer, webhookBaseURL string, caBundle []byte) {
	t.Helper()
	sideEffects := admissionregistrationv1.SideEffectClassNone
	failPolicy := admissionregistrationv1.Fail
	timeout := int32(10)
	mutateURL := webhookBaseURL + webhooks.MutatePath
	validateURL := webhookBaseURL + webhooks.ValidatePath

	mutCfg := admissionregistrationv1.MutatingWebhookConfiguration{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admissionregistration.k8s.io/v1",
			Kind:       "MutatingWebhookConfiguration",
		},
		ObjectMeta: metav1.ObjectMeta{Name: "widget-mutating-webhooks"},
		Webhooks: []admissionregistrationv1.MutatingWebhook{
			{
				Name: "mwidget.example.rustkube.io",
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      &mutateURL,
					CABundle: caBundle,
				},
				Rules: []admissionregistrationv1.RuleWithOperations{
					{
						Operations: []admissionregistrationv1.OperationType{
							admissionregistrationv1.Create,
							admissionregistrationv1.Update,
						},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{"example.rustkube.io"},
							APIVersions: []string{"v1"},
							Resources:   []string{"widgets"},
						},
					},
				},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             &sideEffects,
				FailurePolicy:           &failPolicy,
				TimeoutSeconds:          &timeout,
			},
		},
	}

	valCfg := admissionregistrationv1.ValidatingWebhookConfiguration{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admissionregistration.k8s.io/v1",
			Kind:       "ValidatingWebhookConfiguration",
		},
		ObjectMeta: metav1.ObjectMeta{Name: "widget-validating-webhooks"},
		Webhooks: []admissionregistrationv1.ValidatingWebhook{
			{
				Name: "vwidget.example.rustkube.io",
				ClientConfig: admissionregistrationv1.WebhookClientConfig{
					URL:      &validateURL,
					CABundle: caBundle,
				},
				Rules: []admissionregistrationv1.RuleWithOperations{
					{
						Operations: []admissionregistrationv1.OperationType{
							admissionregistrationv1.Create,
							admissionregistrationv1.Update,
						},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{"example.rustkube.io"},
							APIVersions: []string{"v1"},
							Resources:   []string{"widgets"},
						},
					},
				},
				AdmissionReviewVersions: []string{"v1"},
				SideEffects:             &sideEffects,
				FailurePolicy:           &failPolicy,
				TimeoutSeconds:          &timeout,
			},
		},
	}

	srv.InstallMutatingWebhooks(t, mutCfg)
	srv.InstallValidatingWebhooks(t, valCfg)
}

func ensureNamespace(ctx context.Context, t *testing.T, cs *kubernetes.Clientset, name string) {
	t.Helper()
	_, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func waitForWebhookTCPReady(ctx context.Context, t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if err := wait.PollUntilContextTimeout(ctx, 25*time.Millisecond, 10*time.Second, true, func(_ context.Context) (bool, error) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return false, nil
		}
		_ = conn.Close()
		return true, nil
	}); err != nil {
		t.Fatalf("webhook server on %s did not become ready: %v", addr, err)
	}
}

// newMTLSWebhookServer creates a controller-runtime webhook.Server enforcing
// mTLS client certificates signed by the harness CA and counting verified mTLS
// TLS handshakes in verifiedCount.
func newMTLSWebhookServer(port int, certDir string, verifiedCount *atomic.Int64) webhook.Server {
	return webhook.NewServer(webhook.Options{
		Host:         "127.0.0.1",
		Port:         port,
		CertDir:      certDir,
		ClientCAName: "client-ca.crt",
		TLSOpts: []func(*tls.Config){
			func(tc *tls.Config) {
				tc.MinVersion = tls.VersionTLS12
				tc.VerifyConnection = func(cs tls.ConnectionState) error {
					if len(cs.VerifiedChains) == 0 {
						return fmt.Errorf("missing verified mTLS client certificate")
					}
					verifiedCount.Add(1)
					return nil
				}
			},
		},
	})
}

func newTestManager(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, opts ctrl.Options) ctrl.Manager {
	t.Helper()
	skipNameValidation := true
	opts.Scheme = scheme
	opts.Metrics = metricsserver.Options{BindAddress: "0"}
	opts.HealthProbeBindAddress = "0"
	opts.Controller = config.Controller{
		SkipNameValidation: &skipNameValidation,
	}
	mgr, err := ctrl.NewManager(cfg, opts)
	if err != nil {
		t.Fatalf("create controller-runtime manager: %v", err)
	}
	return mgr
}
