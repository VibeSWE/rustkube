// Generates upstream Kubernetes v1.37.3 storage fixtures for
// certificates.k8s.io/v1beta1 ClusterTrustBundle, PodCertificateRequest, and
// storagemigration.k8s.io/v1beta1 StorageVersionMigration using the real
// upstream protobuf and JSON storage serializers.
//
// Run from a scratch module directory with k8s.io/api@v0.37.3 and
// k8s.io/apimachinery@v0.37.3:
//   go run /path/to/gen.go /path/to/crates/rustkube/tests/fixtures/ctb_v1beta1
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	certsv1beta1 "k8s.io/api/certificates/v1beta1"
	smv1beta1 "k8s.io/api/storagemigration/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/apimachinery/pkg/types"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func makeDeterministicCA(cn string, seedTag string, serial int64) string {
	seed := sha256.Sum256([]byte("rustkube-ctb-fixture-ca:" + seedTag))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"rustkube-test"},
		},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	// Ed25519 signing is deterministic; rand.Reader is unused by Ed25519.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	must(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Mirrors upstream k8s.io/kubernetes@v1.37.3
// pkg/controller/certificates/clustertrustbundlepublisher/publisher.go:431.
func constructBundleName(signerName string, bundleBytes []byte) string {
	namePrefix := strings.ReplaceAll(signerName, "/", ":") + ":"
	bundleHash := sha256.Sum256(bundleBytes)
	return fmt.Sprintf("%s%x", namePrefix, bundleHash[:12])
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <out-dir>\n", os.Args[0])
		os.Exit(2)
	}
	outDir := os.Args[1]
	must(os.MkdirAll(outDir, 0o755))

	scheme := runtime.NewScheme()
	must(certsv1beta1.AddToScheme(scheme))
	must(smv1beta1.AddToScheme(scheme))

	pbSer := protobuf.NewSerializer(scheme, scheme)
	jsonSer := json.NewSerializerWithOptions(json.DefaultMetaFactory, scheme, scheme, json.SerializerOptions{})

	writeBoth := func(stem string, obj runtime.Object) {
		var pbBuf bytes.Buffer
		must(pbSer.Encode(obj, &pbBuf))
		must(os.WriteFile(filepath.Join(outDir, stem+".pb"), pbBuf.Bytes(), 0o644))

		var jsonBuf bytes.Buffer
		must(jsonSer.Encode(obj, &jsonBuf))
		must(os.WriteFile(filepath.Join(outDir, stem+".json"), jsonBuf.Bytes(), 0o644))
	}

	ts := metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	boolTrue := true

	// 1. Stock K3s / upstream kube-apiserver-serving ClusterTrustBundle (v1beta1).
	servingSigner := "kubernetes.io/kube-apiserver-serving"
	servingPEM := makeDeterministicCA("kube-apiserver-serving-ca", "apiserver-serving", 1001)
	servingName := constructBundleName(servingSigner, []byte(servingPEM))

	ctbServing := &certsv1beta1.ClusterTrustBundle{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "certificates.k8s.io/v1beta1",
			Kind:       "ClusterTrustBundle",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:              servingName,
			UID:               types.UID("c7b00000-0000-4000-8000-000000000001"),
			Generation:        1,
			CreationTimestamp: ts,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "kube-controller-manager",
				"trust.example.com/tier":       "root",
			},
			Annotations: map[string]string{
				"trust.example.com/note": "upstream-v1beta1-bundle",
			},
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion:         "v1",
					Kind:               "ConfigMap",
					Name:               "ca-owner",
					UID:                types.UID("00000000-0000-4000-8000-000000000099"),
					Controller:         &boolTrue,
					BlockOwnerDeletion: &boolTrue,
				},
			},
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:    "kube-controller-manager",
					Operation:  metav1.ManagedFieldsOperationUpdate,
					APIVersion: "certificates.k8s.io/v1beta1",
					Time:       &ts,
					FieldsType: "FieldsV1",
					FieldsV1:   &metav1.FieldsV1{Raw: []byte(`{"f:spec":{"f:signerName":{},"f:trustBundle":{}}}`)},
				},
			},
		},
		Spec: certsv1beta1.ClusterTrustBundleSpec{
			SignerName:  servingSigner,
			TrustBundle: servingPEM,
		},
	}
	writeBoth("ctb_apiserver_serving_v1beta1", ctbServing)

	// 2. Signer-less user-owned ClusterTrustBundle (v1beta1).
	userPEM := makeDeterministicCA("user-root-ca", "user-root", 1002)
	ctbUser := &certsv1beta1.ClusterTrustBundle{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "certificates.k8s.io/v1beta1",
			Kind:       "ClusterTrustBundle",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "user-root-ca",
			UID:               types.UID("c7b00000-0000-4000-8000-000000000002"),
			Generation:        1,
			CreationTimestamp: ts,
			Labels: map[string]string{
				"owner": "platform",
			},
		},
		Spec: certsv1beta1.ClusterTrustBundleSpec{
			SignerName:  "",
			TrustBundle: userPEM,
		},
	}
	writeBoth("ctb_user_nosigner_v1beta1", ctbUser)

	// 3. Upstream v1beta1 PodCertificateRequest (out of scope: must fail closed).
	maxExp := int32(86400)
	pcr := &certsv1beta1.PodCertificateRequest{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "certificates.k8s.io/v1beta1",
			Kind:       "PodCertificateRequest",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pcr-beta",
			Namespace:         "default",
			UID:               types.UID("c7b00000-0000-4000-8000-000000000003"),
			Generation:        1,
			CreationTimestamp: ts,
		},
		Spec: certsv1beta1.PodCertificateRequestSpec{
			SignerName:           "example.com/pod-signer",
			PodName:              "web-0",
			PodUID:               types.UID("11111111-0000-4000-8000-000000000001"),
			ServiceAccountName:   "default",
			ServiceAccountUID:    types.UID("22222222-0000-4000-8000-000000000001"),
			NodeName:             "node-a",
			NodeUID:              types.UID("33333333-0000-4000-8000-000000000001"),
			MaxExpirationSeconds: &maxExp,
			PKIXPublicKey:        []byte{0x30, 0x2a},
			ProofOfPossession:    []byte{0x01, 0x02, 0x03, 0x04},
		},
	}
	writeBoth("pcr_v1beta1", pcr)

	// 4. Upstream v1beta1 StorageVersionMigration (out of scope: must fail closed).
	svm := &smv1beta1.StorageVersionMigration{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "storagemigration.k8s.io/v1beta1",
			Kind:       "StorageVersionMigration",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "migrate-secrets-beta",
			UID:               types.UID("c7b00000-0000-4000-8000-000000000004"),
			Generation:        1,
			CreationTimestamp: ts,
		},
		Spec: smv1beta1.StorageVersionMigrationSpec{
			Resource: metav1.GroupResource{
				Group:    "",
				Resource: "secrets",
			},
		},
	}
	writeBoth("svm_v1beta1", svm)

	fmt.Printf("generated fixtures in %s (serving bundle name: %s)\n", outDir, servingName)
}
