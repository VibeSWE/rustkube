// Command apigen-ir extracts the pinned Kubernetes API schema IR that
// `cargo xtask apigen` turns into Rust.
//
// It is the only Go in the apigen pipeline. It reflects the pinned
// k8s.io/api / k8s.io/apimachinery modules (see go.mod, currently v0.37.3 =
// Kubernetes v1.37.3) and writes the deterministic, sorted JSON IR checked in
// under apigen/ir/<tag>/. It runs when the pinned Kubernetes version is
// bumped, never during a Rust build or in CI: `cargo xtask apigen` generates
// Rust from the checked-in IR offline, without Go or network access.
//
// # Refreshing the IR
//
//	tools/apigen-ir/refresh.sh            # re-extract and overwrite apigen/ir/$K8S_TAG
//	tools/apigen-ir/refresh.sh --check    # re-extract and require zero diff
//	cargo xtask apigen                    # regenerate Rust from the IR
//
// refresh.sh rejects a K8S_TAG that is not vX.Y.Z, or that does not match the
// k8s.io/api and k8s.io/apimachinery versions in go.mod (v1.X.Y <-> v0.X.Y,
// and the two must agree), before it downloads anything. It refuses to read,
// delete or write the IR when apigen/, apigen/ir/ or apigen/ir/$K8S_TAG is a
// symlink, or when apigen/ir does not physically resolve to
// <repo root>/apigen/ir (checked up front and again right before the IR
// directory is replaced). In --check mode a missing OpenAPI pin is an error.
// It needs Go >= 1.26 (the go.mod directive; Go >= 1.24 with toolchain
// auto-download also works) and runs with GOFLAGS=-mod=readonly.
//
// # Subcommands
//
//	apigen-ir extract --out <dir> --openapi-dir <dir>
//	    Reflect over every Phase-1 API group of the pinned k8s.io/api and
//	    k8s.io/apimachinery, cross-check against generated.proto, the Go source
//	    markers and the upstream OpenAPI v3 documents, and write the IR.
//	apigen-ir extract --out <dir> --skip-openapi
//	    Same, without the OpenAPI v3 cross-check (offline smoke runs only; the
//	    checked-in IR must always be produced with --openapi-dir).
//
// # What it extracts and checks (fail closed)
//
//   - collect: runtime.Scheme (AddToScheme, filtered to the group package)
//     plus explicit meta/v1 roots. Every reachable struct; field shape / kind
//     classified into the Rust Kind lattice; nullability matching the Go type
//     (maps always, map values of slice type, lists unless omitempty); custom
//     marshalers (methods of T or *T, including promoted ones, declared
//     outside generated*.pb.go) rejected on the type itself, top-level slices,
//     map keys and map values, before the []byte shortcut, unless the type is
//     in the well-known registry (Time, MicroTime, Duration, FieldsV1,
//     Quantity, IntOrString, RawExtension, Unknown).
//   - proto: generated.proto of each package (an unterminated message is an
//     error). Tag number, field name, fully qualified element type (package +
//     message) and wrapper messages agree with the Go protobuf struct tag; 38
//     upstream opt/rep label typos are an explicit allowlist
//     (knownLabelQuirks) that also fails when an entry goes stale.
//   - markers: Go sources (go/ast, build-constraint aware). +listType,
//     +listMapKey, +patchStrategy, +patchMergeKey, +mapType, +structType,
//     +default and +optional agree with struct tags; merge keys exist on the
//     element type.
//   - defaults: the curated SetDefaults_* table (curated.go) plus +default
//     markers. The target field exists and the op fits its shape; literals are
//     canonical JSON (one value, nothing trailing), fit the field's shape (a
//     list default is a JSON array, a map default a JSON object, a map of
//     slices an object of arrays, a scalar never a container) and integers fit
//     the element's exact width, including type-level expansions; computed
//     rules name a rule; gates match !?Name(,!?Name)* without repeats.
//   - kinds: the curated KindEntry table (plural / scope / subresources /
//     GVK).
//   - OpenAPI: the 11 upstream api/openapi-spec/v3 documents, SHA-256 pinned
//     in index.json. Flattened properties; per-field OpenAPI type vs Go kind
//     (including list / map element types) for every flattened member,
//     including members of inline structs such as TypeMeta's kind and
//     apiVersion; patch strategy + merge key, list type + keys, map type,
//     non-zero defaults, and plural / scope / subresources / GVK derived from
//     the REST paths.
//
// index.json records the schema id (rustkube.apigen.ir/v1), the module
// versions with their go.sum h1: hashes, the OpenAPI document digests, the
// well-known registry and the SHA-256 of every group file. The Rust generator
// refuses group files whose digest does not match.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "extract" {
		fmt.Fprintln(os.Stderr, "usage: apigen-ir extract --out <dir> (--openapi-dir <dir> | --skip-openapi)")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("extract", flag.ExitOnError)
	out := fs.String("out", "", "output directory for the IR (e.g. apigen/ir/v1.37.3)")
	openapiDir := fs.String("openapi-dir", "", "directory holding the pinned upstream api/openapi-spec/v3/*.json files")
	skipOpenAPI := fs.Bool("skip-openapi", false, "skip the OpenAPI v3 cross-check (never for the checked-in IR)")
	if err := fs.Parse(os.Args[2:]); err != nil {
		os.Exit(2)
	}
	if *out == "" || (*openapiDir == "") == !*skipOpenAPI {
		fmt.Fprintln(os.Stderr, "apigen-ir: need --out and exactly one of --openapi-dir / --skip-openapi")
		os.Exit(2)
	}
	if err := run(*out, *openapiDir); err != nil {
		fmt.Fprintln(os.Stderr, "apigen-ir:", err)
		os.Exit(1)
	}
}

func run(out, openapiDir string) error {
	x, err := newExtractor()
	if err != nil {
		return err
	}
	if err := x.collect(); err != nil {
		return err
	}
	if err := x.checkProto(); err != nil {
		return err
	}
	if err := x.applyMarkers(); err != nil {
		return err
	}
	if err := x.buildKinds(); err != nil {
		return err
	}
	if err := x.buildDefaults(); err != nil {
		return err
	}
	var oa *openAPIReport
	if openapiDir != "" {
		oa, err = x.checkOpenAPI(openapiDir)
		if err != nil {
			return err
		}
	}
	stats, err := x.emit(out, oa)
	if err != nil {
		return err
	}
	fmt.Println(stats)
	return nil
}
