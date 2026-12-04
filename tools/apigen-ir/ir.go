package main

// IR schema (`rustkube.apigen.ir/v1`). Every struct here is serialised with
// encoding/json in declaration order; slices are sorted by the extractor, so
// the output is byte-for-byte deterministic for a given k8s.io/api version.

const irSchema = "rustkube.apigen.ir/v1"

// irIndex is `index.json`: provenance plus the digest of every group file.
type irIndex struct {
	Schema     string        `json:"schema"`
	Kubernetes string        `json:"kubernetes"`
	Modules    []irModule    `json:"modules"`
	OpenAPIV3  []irDigest    `json:"openapi_v3"`
	WellKnown  []irWellKnown `json:"well_known"`
	Groups     []irGroupRef  `json:"groups"`
}

type irModule struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	// Sum is the go.sum `h1:` hash (base64 SHA-256 dirhash of the module zip).
	Sum string `json:"sum"`
}

type irDigest struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type irGroupRef struct {
	Key      string `json:"key"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Messages int    `json:"messages"`
	Fields   int    `json:"fields"`
}

// irWellKnown documents a hand-written codec type and the custom marshaling
// methods that were detected on it (the fail-closed registry).
type irWellKnown struct {
	Kind    string   `json:"kind"`
	Go      string   `json:"go"`
	Proto   string   `json:"proto,omitempty"`
	JSON    string   `json:"json"`
	Methods []string `json:"methods"`
}

// irGroup is `<group>.json`.
type irGroup struct {
	Schema       string      `json:"schema"`
	Key          string      `json:"key"`
	Group        string      `json:"group"`
	Version      string      `json:"version"`
	GoPackage    string      `json:"go_package"`
	ProtoPackage string      `json:"proto_package,omitempty"`
	Messages     []*irMsg    `json:"messages"`
	Kinds        []irKind    `json:"kinds"`
	Defaults     []irDefault `json:"defaults"`
}

type irMsg struct {
	Name string `json:"name"`
	// Object: embeds metav1.TypeMeta inline (a top-level API object).
	Object bool `json:"object,omitempty"`
	// JSONOnly: no protobuf representation (`+protobuf=false`, e.g. Table).
	JSONOnly bool `json:"json_only,omitempty"`
	// JSONUnion names a polymorphic JSON encoding over a regular protobuf struct
	// (e.g. `schema_or_bool`, `schema_or_array`, `schema_or_string_array` in
	// apiextensions/v1).
	JSONUnion string `json:"json_union,omitempty"`
	// StructType is the `+structType` marker (x-kubernetes-map-type).
	StructType string `json:"struct_type,omitempty"`
	// Custom lists hand-written marshaling methods; always empty for a
	// generated message (non-empty aborts extraction and Rust generation).
	Custom []string   `json:"custom,omitempty"`
	Fields []*irField `json:"fields"`
}

type irType struct {
	// Shape: value | ptr | list | map | map_list.
	Shape string `json:"shape"`
	// Kind: bool i32 i64 u32 u64 f64 str bytes time micro_time duration
	// quantity int_or_string fields_v1 raw_extension any msg.
	Kind string `json:"kind"`
	// Msg is "<group key>.<Name>" for kind msg.
	Msg string `json:"msg,omitempty"`
}

type irField struct {
	Go   string `json:"go"`
	JSON string `json:"json,omitempty"`
	// Tag is the protobuf field number (0 = JSON-only, e.g. inline TypeMeta).
	Tag       int    `json:"tag,omitempty"`
	ProtoName string `json:"proto_name,omitempty"`
	Type      irType `json:"type"`
	GoType    string `json:"go_type"`
	OmitEmpty bool   `json:"omit_empty,omitempty"`
	OmitZero  bool   `json:"omit_zero,omitempty"`
	Inline    bool   `json:"inline,omitempty"`
	// Nullable: Go nil and empty are observably different (slice / []byte
	// without omitempty: `null` vs `[]`; every map: `null` / absent vs `{}`,
	// which decoding and defaulting distinguish). Rust storage is Option<_>.
	Nullable bool `json:"nullable,omitempty"`
	// NullableValue: map value is a slice ([]byte, []string), so a member is
	// JSON `null` (nil) or `""` / `[]` (empty). Rust value type is Option<_>.
	NullableValue bool `json:"nullable_value,omitempty"`
	// ProtoWrapped: a named slice type encoded as a nested
	// `message { repeated T items = 1; }` (metav1.Verbs, ExtraValue).
	ProtoWrapped bool `json:"proto_wrapped,omitempty"`
	Optional     bool `json:"optional,omitempty"`
	// Strategic-merge-patch / server-side-apply metadata.
	PatchStrategy string   `json:"patch_strategy,omitempty"`
	PatchMergeKey string   `json:"patch_merge_key,omitempty"`
	ListType      string   `json:"list_type,omitempty"`
	ListMapKeys   []string `json:"list_map_keys,omitempty"`
	MapType       string   `json:"map_type,omitempty"`
}

// irKind is one served resource (discovery metadata + envelope GVK).
type irKind struct {
	Kind         string   `json:"kind"`
	Msg          string   `json:"msg"`
	ListKind     string   `json:"list_kind,omitempty"`
	ListMsg      string   `json:"list_msg,omitempty"`
	Plural       string   `json:"plural"`
	Singular     string   `json:"singular"`
	Namespaced   bool     `json:"namespaced"`
	ShortNames   []string `json:"short_names"`
	Categories   []string `json:"categories"`
	Subresources []string `json:"subresources"`
}

// irDefault is one defaulting rule attached to a message field.
type irDefault struct {
	// Msg / Field locate the defaulted field (Field is the JSON name, or the Go
	// name of an inline field).
	Msg   string `json:"msg"`
	Field string `json:"field"`
	// Root limits the rule to occurrences under this root object ("" = every
	// occurrence of Msg, the defaulter-gen semantics of SetDefaults_<Msg>).
	Root string `json:"root,omitempty"`
	// Op: set_if_empty | set_if_nil | allocate_if_nil | computed.
	Op string `json:"op"`
	// Value is the canonical JSON literal for set_*/allocate ops.
	Value string `json:"value,omitempty"`
	// Source: marker (`+default=`) | set_defaults (upstream SetDefaults_*).
	Source string `json:"source"`
	// Func is the upstream function ("SetDefaults_Container",
	// "+default marker").
	Func string `json:"func"`
	// Rule names the hand-written logic of a computed default.
	Rule string `json:"rule,omitempty"`
	// Gate is the feature-gate condition guarding the rule, if any: a
	// comma-separated conjunction of gate names, each optionally prefixed with
	// `!` for "disabled" ("PodLevelResources,!PodLevelResourcesFixDefaulting").
	Gate string `json:"gate,omitempty"`
}
