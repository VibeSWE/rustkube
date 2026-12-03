package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// markers are the `// +key=value` comment markers that openapi-gen and
// defaulter-gen read from the Go source. Keys may repeat (`+listMapKey`).
type markers map[string][]string

func (m markers) one(key string) (string, error) {
	v := m[key]
	switch len(v) {
	case 0:
		return "", nil
	case 1:
		return v[0], nil
	}
	return "", fmt.Errorf("marker +%s given %d times (%q)", key, len(v), v)
}

// typeSource is what the Go source (not reflection) says about one named type.
type typeSource struct {
	markers markers
	fields  map[string]markers // Go field name -> field markers
	// methods maps a marshaling method name to the file declaring it
	// (receiver T or *T).
	methods map[string]string
	// defPkg / defName name the struct this type is defined from
	// (`type List metav1.List`); empty for struct literals.
	defPkg, defName string
}

// pkgSource is the parsed source of one Go package.
type pkgSource struct {
	dir    string
	types  map[string]*typeSource
	consts map[string]string // const name -> literal source text
	files  []string
}

// marshalMethods are the methods whose presence outside generated protobuf code
// marks a custom (hand-written) codec.
var marshalMethods = map[string]bool{
	"MarshalJSON": true, "UnmarshalJSON": true,
	"MarshalText": true, "UnmarshalText": true,
	"MarshalCBOR": true, "UnmarshalCBOR": true,
	"Marshal": true, "MarshalTo": true, "MarshalToSizedBuffer": true, "Unmarshal": true,
}

func isGeneratedProtoFile(name string) bool {
	return strings.HasPrefix(name, "generated") && strings.HasSuffix(name, ".pb.go")
}

// packageDirs resolves import paths to module-cache directories through the
// go command (honours GOFLAGS=-mod=readonly and the pinned go.sum).
func packageDirs(pkgs []string) (map[string]string, error) {
	args := append([]string{"list", "-f", "{{.ImportPath}}\t{{.Dir}}"}, pkgs...)
	cmd := exec.Command("go", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %v: %s", err, stderr.String())
	}
	dirs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		ip, dir, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, fmt.Errorf("go list: bad line %q", line)
		}
		dirs[ip] = dir
	}
	for _, p := range pkgs {
		if dirs[p] == "" {
			return nil, fmt.Errorf("go list: no directory for %s", p)
		}
	}
	return dirs, nil
}

func parsePackage(dir string) (*pkgSource, error) {
	ents, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	sort.Strings(ents)
	ps := &pkgSource{dir: dir, types: map[string]*typeSource{}, consts: map[string]string{}}
	fset := token.NewFileSet()
	ctx := build.Default
	for _, path := range ents {
		name := filepath.Base(path)
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		ok, err := ctx.MatchFile(dir, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue // excluded by build tags (e.g. fieldsv1_string.go vs fieldsv1_byte.go)
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		ps.files = append(ps.files, name)
		imports := map[string]string{}
		for _, im := range f.Imports {
			path, _ := strconv.Unquote(im.Path.Value)
			alias := filepath.Base(path)
			if im.Name != nil {
				alias = im.Name.Name
			}
			imports[alias] = path
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				ps.addGenDecl(d, imports)
			case *ast.FuncDecl:
				ps.addFunc(d, name)
			}
		}
	}
	return ps, nil
}

func (ps *pkgSource) typ(name string) *typeSource {
	t := ps.types[name]
	if t == nil {
		t = &typeSource{markers: markers{}, fields: map[string]markers{}, methods: map[string]string{}}
		ps.types[name] = t
	}
	return t
}

func (ps *pkgSource) addGenDecl(d *ast.GenDecl, imports map[string]string) {
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			t := ps.typ(s.Name.Name)
			doc := s.Doc
			if doc == nil && len(d.Specs) == 1 {
				doc = d.Doc
			}
			mergeMarkers(t.markers, parseMarkers(doc))
			if sel, ok := s.Type.(*ast.SelectorExpr); ok && s.Assign == 0 {
				if id, ok := sel.X.(*ast.Ident); ok {
					t.defPkg, t.defName = imports[id.Name], sel.Sel.Name
				}
			}
			st, ok := s.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, f := range st.Fields.List {
				m := parseMarkers(f.Doc)
				if len(f.Names) == 0 {
					t.fields[embeddedName(f.Type)] = m
				}
				for _, n := range f.Names {
					t.fields[n.Name] = m
				}
			}
		case *ast.ValueSpec:
			if d.Tok != token.CONST {
				continue
			}
			for i, n := range s.Names {
				if i < len(s.Values) {
					if lit, ok := s.Values[i].(*ast.BasicLit); ok {
						ps.consts[n.Name] = lit.Value
					}
				}
			}
		}
	}
}

func embeddedName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return embeddedName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	}
	return ""
}

func (ps *pkgSource) addFunc(d *ast.FuncDecl, file string) {
	if d.Recv == nil || len(d.Recv.List) != 1 || !marshalMethods[d.Name.Name] {
		return
	}
	recv := embeddedName(d.Recv.List[0].Type)
	if recv == "" {
		return
	}
	ps.typ(recv).methods[d.Name.Name] = file
}

func mergeMarkers(dst, src markers) {
	for k, v := range src {
		dst[k] = append(dst[k], v...)
	}
}

// parseMarkers reads `+key=value` / `+key` lines. `+k8s:` declarative
// validation tags and `+genclient`-style generator tags are kept verbatim but
// only the openapi/defaulter keys are interpreted.
func parseMarkers(cg *ast.CommentGroup) markers {
	m := markers{}
	if cg == nil {
		return m
	}
	for _, c := range cg.List {
		line := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
		if !strings.HasPrefix(line, "+") {
			continue
		}
		key, val, _ := strings.Cut(line[1:], "=")
		m[strings.TrimSpace(key)] = append(m[strings.TrimSpace(key)], strings.TrimSpace(val))
	}
	return m
}

// customMethods lists the hand-written marshaling methods of a type, as
// "Method@file", sorted. Methods in generated protobuf files are not custom.
func (t *typeSource) customMethods() []string {
	var out []string
	for name, file := range t.methods {
		switch name {
		case "Marshal", "MarshalTo", "MarshalToSizedBuffer", "Unmarshal":
			if isGeneratedProtoFile(file) {
				continue
			}
		}
		out = append(out, name+"@"+file)
	}
	sort.Strings(out)
	return out
}

// resolveDefault turns a `+default=` marker value into canonical JSON.
// `ref(Name)` resolves a package-level constant of the declaring package.
func (ps *pkgSource) resolveDefault(raw string) (string, error) {
	if strings.HasPrefix(raw, "ref(") && strings.HasSuffix(raw, ")") {
		name := raw[4 : len(raw)-1]
		if i := strings.LastIndex(name, "."); i >= 0 {
			name = name[i+1:]
		}
		lit, ok := ps.consts[name]
		if !ok {
			return "", fmt.Errorf("+default=%s: constant %s not found", raw, name)
		}
		if s, err := strconv.Unquote(lit); err == nil {
			return canonicalJSON(strconv.Quote(s))
		}
		return canonicalJSON(lit)
	}
	return canonicalJSON(raw)
}
