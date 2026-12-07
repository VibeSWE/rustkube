//go:build ignore

// Generates upstream k8s.io/api v0.37.3 protobuf (`k8s\0` + runtime.Unknown)
// golden fixtures for `crates/rustkube/tests/suite/import_snapshot.rs`.
//
// Regenerate from a k8s.io/api v0.37.3 module checkout (or GOMODCACHE):
//   cd "$(go env GOMODCACHE)/k8s.io/api@v0.37.3"
//   GOWORK=off go run /path/to/crates/rustkube/tests/fixtures/dra_golden/gen.go \
//                     /path/to/crates/rustkube/tests/fixtures/dra_golden
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	resourcev1 "k8s.io/api/resource/v1"
	resourcev1alpha3 "k8s.io/api/resource/v1alpha3"
	resourcev1beta1 "k8s.io/api/resource/v1beta1"
	resourcev1beta2 "k8s.io/api/resource/v1beta2"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/apimachinery/pkg/types"
)

func strPtr(s string) *string { return &s }

func qtyPtr(s string) *resource.Quantity {
	q := resource.MustParse(s)
	return &q
}

func deepNestedJSON(depth int) []byte {
	var b strings.Builder
	for i := 0; i < depth; i++ {
		b.WriteString(`{"d":`)
	}
	b.WriteString(`"deep-130"`)
	for i := 0; i < depth; i++ {
		b.WriteByte('}')
	}
	return []byte(b.String())
}

func appendVarint(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func appendBytesField(dst []byte, fieldNum uint64, payload []byte) []byte {
	dst = appendVarint(dst, (fieldNum<<3)|2)
	dst = appendVarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

// spliceTag13IntoFirstDevice splices historical k8s v1.36 protobuf tag 13
// (`nodeAllocatableResourceMappings`, map<string, NodeAllocatableResourceMapping>)
// into `spec.devices[0]` of a Go-marshaled v1 ResourceSlice envelope.
func spliceTag13IntoFirstDevice(envelope []byte) ([]byte, error) {
	if !bytes.HasPrefix(envelope, []byte("k8s\x00")) {
		return nil, fmt.Errorf("missing k8s\\0 prefix")
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(envelope[4:]); err != nil {
		return nil, fmt.Errorf("unmarshal Unknown: %w", err)
	}
	// Build map entry: {1: "cpu", 2: {1: "cores"}} -> field 13 on Device.
	mappingVal := appendBytesField(nil, 1, []byte("cores"))
	var mapEntry []byte
	mapEntry = appendBytesField(mapEntry, 1, []byte("cpu"))
	mapEntry = appendBytesField(mapEntry, 2, mappingVal)
	tag13Bytes := appendBytesField(nil, 13, mapEntry)

	// Walk ResourceSlice top-level fields to locate field 2 (spec), then field 6
	// (devices[0]) inside spec, and append tag 13 to devices[0].
	patchedRaw, err := patchLenDelimField(unk.Raw, 2, func(specBytes []byte) ([]byte, error) {
		return patchLenDelimField(specBytes, 6, func(devBytes []byte) ([]byte, error) {
			out := make([]byte, 0, len(devBytes)+len(tag13Bytes))
			out = append(out, devBytes...)
			out = append(out, tag13Bytes...)
			return out, nil
		})
	})
	if err != nil {
		return nil, err
	}
	unk.Raw = patchedRaw
	body, err := unk.Marshal()
	if err != nil {
		return nil, err
	}
	return append([]byte("k8s\x00"), body...), nil
}

// spliceTag7IntoFirstRawExt splices an extra varint field tag 7 (0x38 0x01)
// onto the `runtime.RawExtension` wrapper message at
// `spec(2).config[0](2).deviceConfiguration(1).opaque(1).parameters(2)`,
// leaving the opaque field-1 JSON payload untouched.
func spliceTag7IntoFirstRawExt(envelope []byte) ([]byte, error) {
	if !bytes.HasPrefix(envelope, []byte("k8s\x00")) {
		return nil, fmt.Errorf("missing k8s\\0 prefix")
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(envelope[4:]); err != nil {
		return nil, fmt.Errorf("unmarshal Unknown: %w", err)
	}
	extraTag7 := []byte{0x38, 0x01} // field 7, wire type 0 (varint), value 1
	patchedRaw, err := patchLenDelimField(unk.Raw, 2, func(spec []byte) ([]byte, error) {
		return patchLenDelimField(spec, 2, func(cfg []byte) ([]byte, error) {
			return patchLenDelimField(cfg, 1, func(dc []byte) ([]byte, error) {
				return patchLenDelimField(dc, 1, func(op []byte) ([]byte, error) {
					return patchLenDelimField(op, 2, func(rawExt []byte) ([]byte, error) {
						out := make([]byte, 0, len(rawExt)+len(extraTag7))
						out = append(out, rawExt...)
						out = append(out, extraTag7...)
						return out, nil
					})
				})
			})
		})
	})
	if err != nil {
		return nil, err
	}
	unk.Raw = patchedRaw
	body, err := unk.Marshal()
	if err != nil {
		return nil, err
	}
	return append([]byte("k8s\x00"), body...), nil
}

// spliceTag7IntoCreationTimestamp splices an extra varint field tag 7
// (0x38 0x01) inside `metadata(1).creationTimestamp(8)` of a v1 DeviceClass
// envelope. `Time`'s codec skips unknown tags during decode, so the migrate
// re-encode byte-compare must reject it as non-canonical or unknown protobuf.
func spliceTag7IntoCreationTimestamp(envelope []byte) ([]byte, error) {
	if !bytes.HasPrefix(envelope, []byte("k8s\x00")) {
		return nil, fmt.Errorf("missing k8s\\0 prefix")
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(envelope[4:]); err != nil {
		return nil, fmt.Errorf("unmarshal Unknown: %w", err)
	}
	extraTag7 := []byte{0x38, 0x01} // field 7, wire type 0 (varint), value 1
	patchedRaw, err := patchLenDelimField(unk.Raw, 1, func(meta []byte) ([]byte, error) {
		return patchLenDelimField(meta, 8, func(ts []byte) ([]byte, error) {
			out := make([]byte, 0, len(ts)+len(extraTag7))
			out = append(out, ts...)
			out = append(out, extraTag7...)
			return out, nil
		})
	})
	if err != nil {
		return nil, err
	}
	unk.Raw = patchedRaw
	body, err := unk.Marshal()
	if err != nil {
		return nil, err
	}
	return append([]byte("k8s\x00"), body...), nil
}

// clearEnvelopeVersion clears `TypeMeta.APIVersion` on a `k8s\0` envelope.
func clearEnvelopeVersion(envelope []byte) ([]byte, error) {
	if !bytes.HasPrefix(envelope, []byte("k8s\x00")) {
		return nil, fmt.Errorf("missing k8s\\0 prefix")
	}
	var unk runtime.Unknown
	if err := unk.Unmarshal(envelope[4:]); err != nil {
		return nil, err
	}
	unk.TypeMeta.APIVersion = ""
	body, err := unk.Marshal()
	if err != nil {
		return nil, err
	}
	return append([]byte("k8s\x00"), body...), nil
}

func patchLenDelimField(msg []byte, wantField uint64, patch func([]byte) ([]byte, error)) ([]byte, error) {
	var out []byte
	i := 0
	patched := false
	for i < len(msg) {
		key, n := binary.Uvarint(msg[i:])
		if n <= 0 {
			return nil, fmt.Errorf("invalid varint at %d", i)
		}
		fieldNum := key >> 3
		wireType := key & 7
		start := i
		i += n
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(msg[i:])
			if vn <= 0 {
				return nil, fmt.Errorf("invalid varint value at %d", i)
			}
			i += vn
			out = append(out, msg[start:i]...)
		case 1:
			i += 8
			out = append(out, msg[start:i]...)
		case 2:
			ln, lnN := binary.Uvarint(msg[i:])
			if lnN <= 0 {
				return nil, fmt.Errorf("invalid len at %d", i)
			}
			i += lnN
			payload := msg[i : i+int(ln)]
			i += int(ln)
			if fieldNum == wantField && !patched {
				next, err := patch(payload)
				if err != nil {
					return nil, err
				}
				out = appendBytesField(out, fieldNum, next)
				patched = true
			} else {
				out = append(out, msg[start:i]...)
			}
		case 5:
			i += 4
			out = append(out, msg[start:i]...)
		default:
			return nil, fmt.Errorf("unsupported wire type %d", wireType)
		}
	}
	if !patched {
		return nil, fmt.Errorf("field %d not found", wantField)
	}
	return out, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <out-dir>\n", os.Args[0])
		os.Exit(2)
	}
	outDir := os.Args[1]
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		panic(err)
	}

	scheme := runtime.NewScheme()
	if err := resourcev1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := resourcev1beta2.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := resourcev1beta1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if err := resourcev1alpha3.AddToScheme(scheme); err != nil {
		panic(err)
	}
	ser := protobuf.NewSerializer(scheme, scheme)

	ts := metav1.NewTime(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	bigIntParams := []byte(`{"driverMode":"exclusive","serial":18446744073709551617}`)
	deepParams := deepNestedJSON(130)

	write := func(name string, obj runtime.Object) []byte {
		var buf bytes.Buffer
		if err := ser.Encode(obj, &buf); err != nil {
			panic(fmt.Errorf("encode %s: %w", name, err))
		}
		data := buf.Bytes()
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("wrote %s (%d bytes)\n", name, len(data))
		return data
	}

	// 1. v1 DeviceClass with big-integer (18446744073709551617) and 130-deep opaque parameters.
	dcBytes := write("deviceclass_v1.pb", &resourcev1.DeviceClass{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1", Kind: "DeviceClass"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "gpu.example.com",
			UID:               types.UID("10000000-0000-4000-8000-000000000001"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1.DeviceClassSpec{
			Config: []resourcev1.DeviceClassConfiguration{
				{
					DeviceConfiguration: resourcev1.DeviceConfiguration{
						Opaque: &resourcev1.OpaqueDeviceConfiguration{
							Driver:     "gpu.example.com",
							Parameters: runtime.RawExtension{Raw: bigIntParams},
						},
					},
				},
				{
					DeviceConfiguration: resourcev1.DeviceConfiguration{
						Opaque: &resourcev1.OpaqueDeviceConfiguration{
							Driver:     "gpu.example.com",
							Parameters: runtime.RawExtension{Raw: deepParams},
						},
					},
				},
			},
		},
	})

	// 2. v1 ResourceClaim with status.allocation and status.devices.
	write("resourceclaim_v1.pb", &resourcev1.ResourceClaim{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1", Kind: "ResourceClaim"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "claim-v1",
			Namespace:         "demo",
			UID:               types.UID("10000000-0000-4000-8000-000000000002"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1.ResourceClaimSpec{
			Devices: resourcev1.DeviceClaim{
				Requests: []resourcev1.DeviceRequest{
					{
						Name: "gpu",
						Exactly: &resourcev1.ExactDeviceRequest{
							DeviceClassName: "gpu.example.com",
							AllocationMode:  resourcev1.DeviceAllocationModeExactCount,
							Count:           1,
							Tolerations: []resourcev1.DeviceToleration{
								{
									Key:      "example.com/unhealthy",
									Operator: resourcev1.DeviceTolerationOpExists,
									Effect:   resourcev1.DeviceTaintEffectNoExecute,
								},
							},
						},
					},
				},
			},
		},
		Status: resourcev1.ResourceClaimStatus{
			Allocation: &resourcev1.AllocationResult{
				Devices: resourcev1.DeviceAllocationResult{
					Results: []resourcev1.DeviceRequestAllocationResult{
						{
							Request: "gpu",
							Driver:  "gpu.example.com",
							Pool:    "node-a",
							Device:  "gpu-0",
							ConsumedCapacity: map[resourcev1.QualifiedName]resource.Quantity{
								"memory": resource.MustParse("8Gi"),
							},
							BindingConditions:        []string{"Ready"},
							BindingFailureConditions: []string{"Failed"},
						},
					},
				},
			},
			Devices: []resourcev1.AllocatedDeviceStatus{
				{
					Driver: "gpu.example.com",
					Pool:   "node-a",
					Device: "gpu-0",
					Conditions: []metav1.Condition{
						{
							Type:               "Ready",
							Status:             metav1.ConditionTrue,
							Reason:             "Prepared",
							Message:            "device ready",
							LastTransitionTime: ts,
						},
					},
					Data: &runtime.RawExtension{Raw: bigIntParams},
					NetworkData: &resourcev1.NetworkDeviceData{
						InterfaceName: "net0",
						IPs:           []string{"10.0.0.2/24"},
					},
				},
			},
		},
	})

	// 3. v1 ResourceClaimTemplate.
	write("resourceclaimtemplate_v1.pb", &resourcev1.ResourceClaimTemplate{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1", Kind: "ResourceClaimTemplate"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "tmpl-v1",
			Namespace:         "demo",
			UID:               types.UID("10000000-0000-4000-8000-000000000003"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1.ResourceClaimTemplateSpec{
			Spec: resourcev1.ResourceClaimSpec{
				Devices: resourcev1.DeviceClaim{
					Requests: []resourcev1.DeviceRequest{
						{
							Name: "gpu",
							Exactly: &resourcev1.ExactDeviceRequest{
								DeviceClassName: "gpu.example.com",
								AllocationMode:  resourcev1.DeviceAllocationModeExactCount,
								Count:           2,
							},
						},
					},
				},
			},
		},
	})

	// 4. v1 ResourceSlice with taints, capacity, bindingConditions, and nodeAllocatableResources.
	sliceBytes := write("resourceslice_v1.pb", &resourcev1.ResourceSlice{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1", Kind: "ResourceSlice"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "node-a-gpu-v1",
			UID:               types.UID("10000000-0000-4000-8000-000000000004"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1.ResourceSliceSpec{
			Driver:   "gpu.example.com",
			Pool:     resourcev1.ResourcePool{Name: "node-a", Generation: 1, ResourceSliceCount: 1},
			NodeName: strPtr("node-a"),
			Devices: []resourcev1.Device{
				{
					Name: "gpu-0",
					Capacity: map[resourcev1.QualifiedName]resourcev1.DeviceCapacity{
						"memory": {Value: resource.MustParse("16Gi")},
					},
					Taints: []resourcev1.DeviceTaint{
						{
							Key:       "example.com/maintenance",
							Value:     "true",
							Effect:    resourcev1.DeviceTaintEffectNoExecute,
							TimeAdded: &ts,
						},
					},
					BindingConditions: []string{"Ready"},
					NodeAllocatableResources: map[corev1.ResourceName]resourcev1.NodeAllocatableResource{
						corev1.ResourceCPU: {
							Mapping: &resourcev1.NodeAllocatableMapping{
								CapacityKey:        (*resourcev1.QualifiedName)(strPtr("cores")),
								CapacityMultiplier: qtyPtr("2"),
							},
							Overhead: &resourcev1.NodeAllocatableOverhead{
								PerPod:       qtyPtr("100m"),
								PerContainer: qtyPtr("50m"),
							},
						},
					},
				},
			},
		},
	})

	// 5. v1 DeviceTaintRule.
	write("devicetaintrule_v1.pb", &resourcev1.DeviceTaintRule{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1", Kind: "DeviceTaintRule"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "drain-v1",
			UID:               types.UID("10000000-0000-4000-8000-000000000005"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1.DeviceTaintRuleSpec{
			DeviceSelector: &resourcev1.DeviceTaintSelector{
				Driver: strPtr("gpu.example.com"),
				Pool:   strPtr("node-a"),
				Device: strPtr("gpu-0"),
			},
			Taint: resourcev1.DeviceTaint{
				Key:       "example.com/unhealthy",
				Value:     "true",
				Effect:    resourcev1.DeviceTaintEffectNoExecute,
				TimeAdded: &ts,
			},
		},
	})

	// 6. Historical unknown tag 13 (`nodeAllocatableResourceMappings`) on a v1 ResourceSlice,
	//    plus extra tag 7 on RawExtension wrapper and empty-version envelope on v1 DeviceClass.
	tag13Slice, err := spliceTag13IntoFirstDevice(sliceBytes)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "resourceslice_v1_unknown_tag13.pb"), tag13Slice, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote resourceslice_v1_unknown_tag13.pb (%d bytes)\n", len(tag13Slice))

	rawExtTag7, err := spliceTag7IntoFirstRawExt(dcBytes)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "deviceclass_v1_rawext_wrapper_tag7.pb"), rawExtTag7, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote deviceclass_v1_rawext_wrapper_tag7.pb (%d bytes)\n", len(rawExtTag7))

	emptyVer, err := clearEnvelopeVersion(dcBytes)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "deviceclass_v1_empty_version.pb"), emptyVer, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote deviceclass_v1_empty_version.pb (%d bytes)\n", len(emptyVer))

	tsTag7, err := spliceTag7IntoCreationTimestamp(dcBytes)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "deviceclass_v1_creation_ts_tag7.pb"), tsTag7, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote deviceclass_v1_creation_ts_tag7.pb (%d bytes)\n", len(tsTag7))

	// 7-9. Beta / alpha envelopes (one per non-v1 version) — all must fail closed with exit 6.
	write("resourceclaim_v1beta1.pb", &resourcev1beta1.ResourceClaim{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1beta1", Kind: "ResourceClaim"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "claim-b1",
			Namespace:         "demo",
			UID:               types.UID("10000000-0000-4000-8000-000000000011"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1beta1.ResourceClaimSpec{
			Devices: resourcev1beta1.DeviceClaim{
				Requests: []resourcev1beta1.DeviceRequest{
					{
						Name:            "gpu",
						DeviceClassName: "gpu.example.com",
						AllocationMode:  resourcev1beta1.DeviceAllocationModeExactCount,
						Count:           1,
					},
				},
			},
		},
	})

	write("devicetaintrule_v1beta2.pb", &resourcev1beta2.DeviceTaintRule{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1beta2", Kind: "DeviceTaintRule"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "drain-b2",
			UID:               types.UID("10000000-0000-4000-8000-000000000012"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1beta2.DeviceTaintRuleSpec{
			Taint: resourcev1beta2.DeviceTaint{
				Key:    "example.com/unhealthy",
				Value:  "true",
				Effect: resourcev1beta2.DeviceTaintEffectNoExecute,
			},
		},
	})

	write("devicetaintrule_v1alpha3.pb", &resourcev1alpha3.DeviceTaintRule{
		TypeMeta: metav1.TypeMeta{APIVersion: "resource.k8s.io/v1alpha3", Kind: "DeviceTaintRule"},
		ObjectMeta: metav1.ObjectMeta{
			Name:              "drain-a3",
			UID:               types.UID("10000000-0000-4000-8000-000000000013"),
			CreationTimestamp: ts,
		},
		Spec: resourcev1alpha3.DeviceTaintRuleSpec{
			Taint: resourcev1alpha3.DeviceTaint{
				Key:    "example.com/unhealthy",
				Value:  "true",
				Effect: resourcev1alpha3.DeviceTaintEffectNoExecute,
			},
		},
	})
}
