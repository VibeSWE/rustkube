package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// protoFile is the subset of an upstream generated.proto that the cross-check
// needs: messages and their fields.
type protoFile struct {
	pkg  string
	msgs map[string]*protoMsg
}

type protoMsg struct {
	name   string
	fields map[int]*protoField
}

type protoField struct {
	label string // optional | repeated | "" (map)
	typ   string // scalar, message name (possibly qualified) or map<K, V>
	name  string
	num   int
}

var (
	protoFieldRe = regexp.MustCompile(`^(optional|repeated|required)?\s*(map<\s*[\w.]+\s*,\s*[\w.]+\s*>|[\w.]+)\s+(\w+)\s*=\s*(\d+)\s*(\[[^\]]*\])?\s*;$`)
	protoMapRe   = regexp.MustCompile(`^map<\s*([\w.]+)\s*,\s*([\w.]+)\s*>$`)
)

func parseProto(path string) (*protoFile, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	pf := &protoFile{msgs: map[string]*protoMsg{}}
	var cur *protoMsg
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "":
		case strings.HasPrefix(line, "package "):
			pf.pkg = strings.TrimSuffix(strings.TrimPrefix(line, "package "), ";")
		case strings.HasPrefix(line, "message "):
			if cur != nil {
				return nil, fmt.Errorf("%s:%d: nested message not supported", path, ln)
			}
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "message "), "{"))
			cur = &protoMsg{name: name, fields: map[int]*protoField{}}
			if pf.msgs[name] != nil {
				return nil, fmt.Errorf("%s:%d: duplicate message %s", path, ln, name)
			}
			pf.msgs[name] = cur
			if strings.HasSuffix(line, "}") {
				cur = nil
			}
		case line == "}":
			cur = nil
		case cur != nil:
			m := protoFieldRe.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("%s:%d: unparsed proto line %q", path, ln, line)
			}
			num := 0
			fmt.Sscanf(m[4], "%d", &num)
			if cur.fields[num] != nil {
				return nil, fmt.Errorf("%s:%d: duplicate proto tag %d in %s", path, ln, num, cur.name)
			}
			cur.fields[num] = &protoField{label: m[1], typ: strings.ReplaceAll(m[2], " ", ""), name: m[3], num: num}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cur != nil {
		return nil, fmt.Errorf("%s: unterminated message %s at EOF", path, cur.name)
	}
	if pf.pkg == "" {
		return nil, fmt.Errorf("%s: no package declaration", path)
	}
	return pf, nil
}

// protoScalars maps scalar IR kinds to their protobuf type.
var protoScalars = map[string]string{
	"bool": "bool", "i32": "int32", "i64": "int64", "u32": "uint32", "u64": "uint64",
	"f64": "double", "str": "string", "bytes": "bytes",
}

// protoElem is the expected fully qualified protobuf type of an IR element
// (scalars stay unqualified): a well-known kind's registered message, or the
// referenced message in its owning group's proto package.
func (x *extractor) protoElem(t irType) (string, error) {
	if p, ok := protoScalars[t.Kind]; ok {
		return p, nil
	}
	if t.Kind == "msg" {
		key, name, _ := strings.Cut(t.Msg, ".")
		g := x.byKey[key]
		if g == nil || g.proto == nil {
			return "", fmt.Errorf("message %s has no protobuf package", t.Msg)
		}
		return g.proto.pkg + "." + name, nil
	}
	for _, w := range wellKnownTypes() {
		if w.kind == t.Kind && w.proto != "" {
			return w.proto, nil
		}
	}
	return "", fmt.Errorf("kind %s has no protobuf representation", t.Kind)
}

// protoTypeMatches reports whether a type name written in a .proto of package
// curPkg denotes want (fully qualified, or a scalar). Unqualified names resolve
// in curPkg only, so a reference that keeps the message name but moves to
// another package (`k8s.io.api.core.v1.ObjectMeta` for meta/v1.ObjectMeta)
// does not match.
func protoTypeMatches(got, want, curPkg string) bool {
	got = strings.TrimPrefix(got, ".")
	if !strings.Contains(want, ".") {
		return got == want // scalar
	}
	if got == want {
		return true
	}
	return !strings.Contains(got, ".") && curPkg+"."+got == want
}

// checkProto cross-checks every reflected struct tag against the package's
// generated.proto: number, name, label and element type must agree, and every
// proto field must exist in Go. Any disagreement aborts extraction.
func (x *extractor) checkProto() error {
	// Parse every group first: fields reference messages of other groups by
	// their fully qualified protobuf name.
	for _, g := range x.groups {
		dir := x.srcDirs[g.spec.pkg]
		pf, err := parseProto(filepath.Join(dir, "generated.proto"))
		if err != nil {
			return err
		}
		g.proto = pf
	}
	for _, g := range x.groups {
		for _, m := range g.msgs {
			if err := x.checkProtoMsg(g, m); err != nil {
				return fmt.Errorf("%s.%s: proto/Go disagreement: %w", g.spec.key, m.ir.Name, err)
			}
		}
	}
	return x.checkQuirksUsed()
}

func (x *extractor) checkProtoMsg(g *groupState, m *msgState) error {
	tagged := 0
	for _, f := range m.ir.Fields {
		if f.Tag != 0 {
			tagged++
		}
	}
	pm := g.proto.msgs[m.ir.Name]
	if tagged == 0 {
		if pm == nil {
			m.ir.JSONOnly = true
			return nil
		}
		if len(pm.fields) > 0 {
			return fmt.Errorf("Go struct has no protobuf tags but generated.proto declares %d fields", len(pm.fields))
		}
		return nil
	}
	if pm == nil {
		return fmt.Errorf("no message %s in %s generated.proto", m.ir.Name, g.spec.pkg)
	}
	used := map[int]bool{}
	for i, f := range m.ir.Fields {
		if f.Tag == 0 {
			if f.Inline && f.Type.Msg == "meta/v1.TypeMeta" {
				continue // TypeMeta is JSON-only; the envelope carries it in protobuf
			}
			return fmt.Errorf("field %s has no protobuf tag in a protobuf message", f.Go)
		}
		pfld := pm.fields[f.Tag]
		if pfld == nil {
			return fmt.Errorf("field %s: tag %d not in generated.proto", f.Go, f.Tag)
		}
		used[f.Tag] = true
		if pfld.name != f.ProtoName {
			return fmt.Errorf("field %s: tag %d named %q in proto, %q in Go tag", f.Go, f.Tag, pfld.name, f.ProtoName)
		}
		if err := x.checkProtoField(g, m, i, pfld); err != nil {
			return fmt.Errorf("field %s (tag %d): %w", f.Go, f.Tag, err)
		}
		// The struct-tag label must match generated.proto. Upstream has a few
		// historical typos (`rep` on singular fields) that gogo ignores because
		// it generates from the .proto; only those exact fields are tolerated.
		want := "opt"
		if pfld.label == "repeated" || pfld.label == "" {
			want = "rep"
		}
		got := protoLabel(m.sfs[i].Tag.Get("protobuf"))
		if got == "req" && want == "opt" {
			got = "opt"
		}
		if got != want {
			id := g.spec.key + "." + m.ir.Name + "." + f.Go
			if !knownLabelQuirks[id] {
				return fmt.Errorf("field %s: struct tag label %q but generated.proto says %q (add to knownLabelQuirks only after checking the wire)", f.Go, got, pfld.label)
			}
			x.quirksSeen[id] = true
		}
	}
	for n, pf := range pm.fields {
		if !used[n] {
			return fmt.Errorf("proto field %s = %d has no Go struct field", pf.name, n)
		}
	}
	return nil
}

func (x *extractor) checkProtoField(g *groupState, m *msgState, i int, pf *protoField) error {
	f := m.ir.Fields[i]
	elem, err := x.protoElem(f.Type)
	if err != nil {
		return err
	}
	cur := g.proto.pkg
	wrapper := func(name string) error {
		name = strings.TrimPrefix(name, ".")
		local, ok := strings.CutPrefix(name, cur+".")
		if !ok {
			local = name
		}
		if strings.Contains(local, ".") {
			return fmt.Errorf("proto list wrapper %s is not in package %s", name, cur)
		}
		wm := g.proto.msgs[local]
		if wm == nil || !m.namedList[i] {
			return fmt.Errorf("proto type %s is neither %s nor a list wrapper of a named Go slice", name, elem)
		}
		it := wm.fields[1]
		if len(wm.fields) != 1 || it == nil || it.label != "repeated" || it.name != "items" || !protoTypeMatches(it.typ, elem, cur) {
			return fmt.Errorf("proto wrapper %s is not `repeated %s items = 1`", name, elem)
		}
		f.ProtoWrapped = true
		return nil
	}
	switch f.Type.Shape {
	case "value", "ptr":
		if pf.label != "optional" || !protoTypeMatches(pf.typ, elem, cur) {
			return fmt.Errorf("proto `%s %s` vs Go %s (want optional %s)", pf.label, pf.typ, f.GoType, elem)
		}
	case "list":
		if pf.label == "repeated" {
			if !protoTypeMatches(pf.typ, elem, cur) {
				return fmt.Errorf("proto repeated %s, Go element %s", pf.typ, elem)
			}
			return nil
		}
		if pf.label == "optional" {
			return wrapper(pf.typ)
		}
		return fmt.Errorf("proto label %q for a list", pf.label)
	case "map", "map_list":
		mm := protoMapRe.FindStringSubmatch(pf.typ)
		if mm == nil || pf.label != "" || mm[1] != "string" {
			return fmt.Errorf("proto %s %s is not map<string, _>", pf.label, pf.typ)
		}
		if f.Type.Shape == "map_list" {
			return wrapper(mm[2])
		}
		if !protoTypeMatches(mm[2], elem, cur) {
			return fmt.Errorf("proto map value %s, Go %s", mm[2], elem)
		}
	}
	return nil
}

// knownLabelQuirks are upstream struct tags whose opt/rep label disagrees with
// generated.proto (kubernetes v1.37.3). The wire follows the .proto; number,
// name and type are still checked. A quirk that disappears upstream fails
// extraction too, so the list cannot go stale.
var knownLabelQuirks = map[string]bool{
	"authorization/v1.SubjectRulesReviewStatus.Incomplete":  true,
	"core/v1.AttachedVolume.DevicePath":                     true,
	"core/v1.AttachedVolume.Name":                           true,
	"core/v1.ClusterTrustBundleProjection.LabelSelector":    true,
	"core/v1.ClusterTrustBundleProjection.Name":             true,
	"core/v1.ClusterTrustBundleProjection.Path":             true,
	"core/v1.ClusterTrustBundleProjection.SignerName":       true,
	"core/v1.ISCSIPersistentVolumeSource.Portals":           true,
	"core/v1.ISCSIVolumeSource.Portals":                     true,
	"core/v1.NodeSpec.PodCIDRs":                             true,
	"core/v1.NodeSpec.Taints":                               true,
	"core/v1.NodeStatus.Features":                           true,
	"core/v1.PersistentVolumeSpec.MountOptions":             true,
	"core/v1.PodAffinityTerm.MatchLabelKeys":                true,
	"core/v1.PodAffinityTerm.MismatchLabelKeys":             true,
	"core/v1.PodCertificateProjection.CertificateChainPath": true,
	"core/v1.PodCertificateProjection.CredentialBundlePath": true,
	"core/v1.PodCertificateProjection.KeyPath":              true,
	"core/v1.PodCertificateProjection.KeyType":              true,
	"core/v1.PodCertificateProjection.SignerName":           true,
	"core/v1.PodSpec.Overhead":                              true,
	"core/v1.PodSpec.ReadinessGates":                        true,
	"core/v1.PodSpec.SchedulingGates":                       true,
	"core/v1.PodSpec.Tolerations":                           true,
	"core/v1.PodSpec.TopologySpreadConstraints":             true,
	"core/v1.PodStatus.QOSClass":                            true,
	"core/v1.ResourceRequirements.Claims":                   true,
	"core/v1.ServiceAccountTokenProjection.Audience":        true,
	"core/v1.ServiceSpec.ClusterIPs":                        true,
	"core/v1.ServiceSpec.IPFamilies":                        true,
	"core/v1.ServiceSpec.LoadBalancerSourceRanges":          true,
	"core/v1.TopologySpreadConstraint.MatchLabelKeys":       true,
	"discovery/v1.Endpoint.DeprecatedTopology":              true,
	"discovery/v1.EndpointHints.ForNodes":                   true,
	"discovery/v1.EndpointHints.ForZones":                   true,
	"discovery/v1.EndpointSlice.AddressType":                true,
	"networking/v1.NetworkPolicyPeer.IPBlock":                                   true,
	"networking/v1.ServiceCIDRSpec.CIDRs":                                       true,
	"admissionregistration/v1.MutatingAdmissionPolicyBindingSpec.MatchResources": true,
	"admissionregistration/v1.MutatingAdmissionPolicyBindingSpec.ParamRef":      true,
	"admissionregistration/v1.MutatingAdmissionPolicyBindingSpec.PolicyName":    true,
	"admissionregistration/v1.MutatingAdmissionPolicySpec.MatchConstraints":     true,
	"admissionregistration/v1.MutatingAdmissionPolicySpec.ParamKind":            true,
	"admissionregistration/v1.MutatingWebhook.MatchConditions":                  true,
	"admissionregistration/v1.ParamKind.APIVersion":                             true,
	"admissionregistration/v1.ParamKind.Kind":                                   true,
	"admissionregistration/v1.ParamRef.Name":                                    true,
	"admissionregistration/v1.ParamRef.Namespace":                               true,
	"admissionregistration/v1.ParamRef.ParameterNotFoundAction":                 true,
	"admissionregistration/v1.ParamRef.Selector":                                true,
	"admissionregistration/v1.Rule.Scope":                                       true,
	"admissionregistration/v1.ValidatingAdmissionPolicyBindingSpec.MatchResources": true,
	"admissionregistration/v1.ValidatingAdmissionPolicyBindingSpec.ParamRef":    true,
	"admissionregistration/v1.ValidatingAdmissionPolicyBindingSpec.PolicyName":  true,
	"admissionregistration/v1.ValidatingAdmissionPolicySpec.MatchConstraints":   true,
	"admissionregistration/v1.ValidatingAdmissionPolicySpec.ParamKind":          true,
	"admissionregistration/v1.ValidatingWebhook.MatchConditions":                true,
	"admissionregistration/v1alpha1.MutatingAdmissionPolicyBindingSpec.MatchResources": true,
	"admissionregistration/v1alpha1.MutatingAdmissionPolicyBindingSpec.ParamRef":       true,
	"admissionregistration/v1alpha1.MutatingAdmissionPolicyBindingSpec.PolicyName":     true,
	"admissionregistration/v1alpha1.MutatingAdmissionPolicySpec.MatchConstraints":      true,
	"admissionregistration/v1alpha1.MutatingAdmissionPolicySpec.ParamKind":             true,
	"admissionregistration/v1alpha1.ParamKind.APIVersion":                              true,
	"admissionregistration/v1alpha1.ParamKind.Kind":                                    true,
	"admissionregistration/v1alpha1.ParamRef.Name":                                     true,
	"admissionregistration/v1alpha1.ParamRef.Namespace":                                true,
	"admissionregistration/v1alpha1.ParamRef.ParameterNotFoundAction":                  true,
	"admissionregistration/v1alpha1.ParamRef.Selector":                                 true,
	"admissionregistration/v1alpha1.ValidatingAdmissionPolicyBindingSpec.MatchResources": true,
	"admissionregistration/v1alpha1.ValidatingAdmissionPolicyBindingSpec.ParamRef":     true,
	"admissionregistration/v1alpha1.ValidatingAdmissionPolicyBindingSpec.PolicyName":   true,
	"admissionregistration/v1alpha1.ValidatingAdmissionPolicySpec.MatchConstraints":    true,
	"admissionregistration/v1alpha1.ValidatingAdmissionPolicySpec.ParamKind":           true,
	"admissionregistration/v1beta1.MutatingAdmissionPolicyBindingSpec.MatchResources":  true,
	"admissionregistration/v1beta1.MutatingAdmissionPolicyBindingSpec.ParamRef":        true,
	"admissionregistration/v1beta1.MutatingAdmissionPolicyBindingSpec.PolicyName":      true,
	"admissionregistration/v1beta1.MutatingAdmissionPolicySpec.MatchConstraints":       true,
	"admissionregistration/v1beta1.MutatingAdmissionPolicySpec.ParamKind":              true,
	"admissionregistration/v1beta1.ParamKind.APIVersion":                               true,
	"admissionregistration/v1beta1.ParamKind.Kind":                                     true,
	"admissionregistration/v1beta1.ParamRef.Name":                                      true,
	"admissionregistration/v1beta1.ParamRef.Namespace":                                 true,
	"admissionregistration/v1beta1.ParamRef.ParameterNotFoundAction":                   true,
	"admissionregistration/v1beta1.ParamRef.Selector":                                  true,
	"admissionregistration/v1beta1.ValidatingAdmissionPolicyBindingSpec.MatchResources": true,
	"admissionregistration/v1beta1.ValidatingAdmissionPolicyBindingSpec.ParamRef":      true,
	"admissionregistration/v1beta1.ValidatingAdmissionPolicyBindingSpec.PolicyName":    true,
	"admissionregistration/v1beta1.ValidatingAdmissionPolicySpec.MatchConstraints":     true,
	"admissionregistration/v1beta1.ValidatingAdmissionPolicySpec.ParamKind":            true,
	"apiextensions/v1.CustomResourceDefinitionNames.ShortNames":                        true,
	"apiextensions/v1.CustomResourceDefinitionStatus.Conditions":                       true,
	"apiextensions/v1.JSONSchemaProps.Definitions":                                     true,
	"apiextensions/v1.JSONSchemaProps.Dependencies":                                    true,
	"batch/v1.PodFailurePolicy.Rules":                                                  true,
	"batch/v1.PodFailurePolicyRule.OnPodConditions":                                    true,
	"batch/v1.SuccessPolicy.Rules":                                                     true,
	"certificates/v1.CertificateSigningRequestSpec.Usages":                             true,
	"certificates/v1.PodCertificateRequestSpec.UnverifiedUserAnnotations":              true,
	"flowcontrol/v1.PolicyRulesWithSubjects.NonResourceRules":                          true,
	"flowcontrol/v1.PolicyRulesWithSubjects.ResourceRules":                             true,
	"node/v1.Overhead.PodFixed":                                                        true,
	"node/v1.Scheduling.NodeSelector":                                                  true,
	"resource/v1.AllocatedDeviceStatus.Conditions":                                     true,
	"resource/v1.AllocatedDeviceStatus.Device":                                         true,
	"resource/v1.AllocatedDeviceStatus.Driver":                                         true,
	"resource/v1.AllocatedDeviceStatus.Pool":                                           true,
	"resource/v1.CapacityRequestPolicy.ValidValues":                                    true,
	"resource/v1.Counter.Value":                                                        true,
	"resource/v1.CounterSet.Counters":                                                  true,
	"resource/v1.Device.NodeAllocatableResources":                                      true,
	"resource/v1.DeviceAllocationConfiguration.Requests":                               true,
	"resource/v1.DeviceAllocationResult.Config":                                        true,
	"resource/v1.DeviceAllocationResult.Results":                                       true,
	"resource/v1.DeviceAttribute.BoolValues":                                           true,
	"resource/v1.DeviceAttribute.IntValues":                                            true,
	"resource/v1.DeviceAttribute.StringValues":                                         true,
	"resource/v1.DeviceAttribute.VersionValues":                                        true,
	"resource/v1.DeviceCapacity.Value":                                                 true,
	"resource/v1.DeviceClaim.Config":                                                   true,
	"resource/v1.DeviceClaim.Constraints":                                              true,
	"resource/v1.DeviceClaim.Requests":                                                 true,
	"resource/v1.DeviceClaimConfiguration.Requests":                                    true,
	"resource/v1.DeviceClassSpec.Config":                                               true,
	"resource/v1.DeviceClassSpec.Selectors":                                            true,
	"resource/v1.DeviceConstraint.Requests":                                            true,
	"resource/v1.DeviceCounterConsumption.Counters":                                    true,
	"resource/v1.DeviceRequest.FirstAvailable":                                         true,
	"resource/v1.DeviceRequestAllocationResult.Tolerations":                            true,
	"resource/v1.DeviceSubRequest.Selectors":                                           true,
	"resource/v1.DeviceSubRequest.Tolerations":                                         true,
	"resource/v1.DeviceTaintRuleSpec.Taint":                                            true,
	"resource/v1.ExactDeviceRequest.Selectors":                                         true,
	"resource/v1.ExactDeviceRequest.Tolerations":                                       true,
	"resource/v1.NetworkDeviceData.IPs":                                                true,
	"resource/v1.ResourceClaimStatus.Devices":                                          true,
	"resource/v1.ResourceClaimStatus.ReservedFor":                                      true,
	"resource/v1.ResourceSliceSpec.Devices":                                            true,
	"resource/v1.ResourceSliceSpec.SharedCounters":                                     true,
	"resource/v1beta1.AllocatedDeviceStatus.Conditions":                                true,
	"resource/v1beta1.AllocatedDeviceStatus.Device":                                    true,
	"resource/v1beta1.AllocatedDeviceStatus.Driver":                                    true,
	"resource/v1beta1.AllocatedDeviceStatus.Pool":                                      true,
	"resource/v1beta1.BasicDevice.NodeAllocatableResources":                            true,
	"resource/v1beta1.CapacityRequestPolicy.ValidValues":                               true,
	"resource/v1beta1.Counter.Value":                                                   true,
	"resource/v1beta1.CounterSet.Counters":                                             true,
	"resource/v1beta1.DeviceAllocationConfiguration.Requests":                          true,
	"resource/v1beta1.DeviceAllocationResult.Config":                                   true,
	"resource/v1beta1.DeviceAllocationResult.Results":                                  true,
	"resource/v1beta1.DeviceAttribute.BoolValues":                                      true,
	"resource/v1beta1.DeviceAttribute.IntValues":                                       true,
	"resource/v1beta1.DeviceAttribute.StringValues":                                    true,
	"resource/v1beta1.DeviceAttribute.VersionValues":                                   true,
	"resource/v1beta1.DeviceCapacity.Value":                                            true,
	"resource/v1beta1.DeviceClaim.Config":                                              true,
	"resource/v1beta1.DeviceClaim.Constraints":                                         true,
	"resource/v1beta1.DeviceClaim.Requests":                                            true,
	"resource/v1beta1.DeviceClaimConfiguration.Requests":                               true,
	"resource/v1beta1.DeviceClassSpec.Config":                                          true,
	"resource/v1beta1.DeviceClassSpec.Selectors":                                       true,
	"resource/v1beta1.DeviceConstraint.Requests":                                       true,
	"resource/v1beta1.DeviceCounterConsumption.Counters":                               true,
	"resource/v1beta1.DeviceRequest.FirstAvailable":                                    true,
	"resource/v1beta1.DeviceRequest.Selectors":                                         true,
	"resource/v1beta1.DeviceRequest.Tolerations":                                       true,
	"resource/v1beta1.DeviceRequestAllocationResult.Tolerations":                       true,
	"resource/v1beta1.DeviceSubRequest.Selectors":                                      true,
	"resource/v1beta1.DeviceSubRequest.Tolerations":                                    true,
	"resource/v1beta1.NetworkDeviceData.IPs":                                           true,
	"resource/v1beta1.ResourceClaimStatus.Devices":                                     true,
	"resource/v1beta1.ResourceClaimStatus.ReservedFor":                                 true,
	"resource/v1beta1.ResourceSliceSpec.Devices":                                       true,
	"resource/v1beta1.ResourceSliceSpec.SharedCounters":                                true,
	"resource/v1beta2.AllocatedDeviceStatus.Conditions":                                true,
	"resource/v1beta2.AllocatedDeviceStatus.Device":                                    true,
	"resource/v1beta2.AllocatedDeviceStatus.Driver":                                    true,
	"resource/v1beta2.AllocatedDeviceStatus.Pool":                                      true,
	"resource/v1beta2.CapacityRequestPolicy.ValidValues":                               true,
	"resource/v1beta2.Counter.Value":                                                   true,
	"resource/v1beta2.CounterSet.Counters":                                             true,
	"resource/v1beta2.Device.NodeAllocatableResources":                                 true,
	"resource/v1beta2.DeviceAllocationConfiguration.Requests":                          true,
	"resource/v1beta2.DeviceAllocationResult.Config":                                   true,
	"resource/v1beta2.DeviceAllocationResult.Results":                                  true,
	"resource/v1beta2.DeviceAttribute.BoolValues":                                      true,
	"resource/v1beta2.DeviceAttribute.IntValues":                                       true,
	"resource/v1beta2.DeviceAttribute.StringValues":                                    true,
	"resource/v1beta2.DeviceAttribute.VersionValues":                                   true,
	"resource/v1beta2.DeviceCapacity.Value":                                            true,
	"resource/v1beta2.DeviceClaim.Config":                                              true,
	"resource/v1beta2.DeviceClaim.Constraints":                                         true,
	"resource/v1beta2.DeviceClaim.Requests":                                            true,
	"resource/v1beta2.DeviceClaimConfiguration.Requests":                               true,
	"resource/v1beta2.DeviceClassSpec.Config":                                          true,
	"resource/v1beta2.DeviceClassSpec.Selectors":                                       true,
	"resource/v1beta2.DeviceConstraint.Requests":                                       true,
	"resource/v1beta2.DeviceCounterConsumption.Counters":                               true,
	"resource/v1beta2.DeviceRequest.FirstAvailable":                                    true,
	"resource/v1beta2.DeviceRequestAllocationResult.Tolerations":                       true,
	"resource/v1beta2.DeviceSubRequest.Selectors":                                      true,
	"resource/v1beta2.DeviceSubRequest.Tolerations":                                    true,
	"resource/v1beta2.DeviceTaintRuleSpec.Taint":                                       true,
	"resource/v1beta2.ExactDeviceRequest.Selectors":                                    true,
	"resource/v1beta2.ExactDeviceRequest.Tolerations":                                  true,
	"resource/v1beta2.NetworkDeviceData.IPs":                                           true,
	"resource/v1beta2.ResourceClaimStatus.Devices":                                     true,
	"resource/v1beta2.ResourceClaimStatus.ReservedFor":                                 true,
	"resource/v1beta2.ResourceSliceSpec.Devices":                                       true,
	"resource/v1beta2.ResourceSliceSpec.SharedCounters":                                true,
	"certificates/v1beta1.CertificateSigningRequestSpec.Usages":                        true,
	"certificates/v1beta1.PodCertificateRequestSpec.UnverifiedUserAnnotations":         true,
	"internal/v1alpha1.ServerStorageVersion.DecodableVersions":                         true,
	"internal/v1alpha1.ServerStorageVersion.ServedVersions":                            true,
	"internal/v1alpha1.StorageVersionStatus.Conditions":                                true,
	"internal/v1alpha1.StorageVersionStatus.StorageVersions":                           true,
	"resource/v1alpha3.DeviceTaintRuleSpec.Taint":                                      true,
	"storage/v1.CSIDriverSpec.TokenRequests":                                           true,
	"storage/v1.CSIDriverSpec.VolumeLifecycleModes":                                    true,
	"storage/v1.StorageClass.MountOptions":                                             true,
}

func (x *extractor) checkQuirksUsed() error {
	for id := range knownLabelQuirks {
		if !x.quirksSeen[id] {
			return fmt.Errorf("knownLabelQuirks entry %s no longer needed: remove it", id)
		}
	}
	return nil
}
