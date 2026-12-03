// Command apigen-ir extracts the pinned Kubernetes API schema IR that
// `cargo xtask apigen` turns into Rust.
//
// It is the only part of the API code generator that needs Go. It runs when the
// pinned Kubernetes version is bumped (see README.md), never during a Rust build
// or in CI: the IR it writes is checked into the repository and the Rust side
// works from that alone.
//
//	apigen-ir extract --out <dir> --openapi-dir <dir>
//	    Reflect over every Phase-1 API group of the pinned k8s.io/api and
//	    k8s.io/apimachinery, cross-check against generated.proto, the Go source
//	    markers and the upstream OpenAPI v3 documents, and write the IR.
//	apigen-ir extract --out <dir> --skip-openapi
//	    Same, without the OpenAPI v3 cross-check (offline smoke runs only; the
//	    checked-in IR must always be produced with --openapi-dir).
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
