//! cel-go compatible type-check diagnostics ([`rk_cel::check_diagnostics`]),
//! checked against the upstream Kubernetes v1.37.3 `ValidatingAdmissionPolicy`
//! type checker (`validating.TypeChecker`, cel-go v0.29.2) run over the served
//! `apps/v1` OpenAPI v3 document. The schema below is the subset of that
//! Deployment schema the expressions reach, typed as `common.SchemaDeclType`
//! types it (an int-or-string field is `dyn`, a field without a type, like
//! `resources.limits`, is dropped) and named as upstream names it
//! (`DeclType.MaybeAssignTypeName`; upstream appends random digits to the
//! root name, dropped from the expectations).
//!
//! Undeclared references are worded as in v1.38.0 (cel-go v0.33.4,
//! `checker/errors.go`): the empty container is no longer mentioned, and a
//! declared name that is close is suggested.

use rk_cel::{CelType, CompileConfig, CompileEnv, ObjectSchema, check_diagnostics};

fn s() -> CelType {
    CelType::string()
}

fn obj(fields: &[(&str, CelType)]) -> CelType {
    let mut o = ObjectSchema::new();
    for (name, ty) in fields {
        o = o.with_field(*name, ty.clone());
    }
    CelType::object(o)
}

fn named(name: &str, fields: &[(&str, CelType)]) -> CelType {
    let mut o = ObjectSchema::new().with_type_name(name);
    for (field, ty) in fields {
        o = o.with_field(*field, ty.clone());
    }
    CelType::object(o)
}

fn string_map() -> CelType {
    CelType::map(s(), s())
}

fn object_meta() -> CelType {
    obj(&[
        ("name", s()),
        ("labels", string_map()),
        ("annotations", string_map()),
        ("creationTimestamp", CelType::Timestamp),
        ("generation", CelType::Int),
        ("deletionGracePeriodSeconds", CelType::Int),
        (
            "ownerReferences",
            CelType::list(obj(&[("controller", CelType::Bool), ("name", s())])),
        ),
        (
            "managedFields",
            CelType::list(obj(&[("time", CelType::Timestamp), ("manager", s())])),
        ),
    ])
}

fn deployment() -> CelType {
    let container = obj(&[
        ("name", s()),
        ("image", s()),
        (
            "ports",
            CelType::list(obj(&[("containerPort", CelType::Int)])),
        ),
        ("resources", obj(&[])),
    ]);
    obj(&[
        ("apiVersion", s()),
        ("kind", s()),
        ("metadata", object_meta()),
        (
            "spec",
            obj(&[
                ("replicas", CelType::Int),
                ("paused", CelType::Bool),
                ("minReadySeconds", CelType::Int),
                ("selector", obj(&[("matchLabels", string_map())])),
                (
                    "strategy",
                    obj(&[("rollingUpdate", obj(&[("maxSurge", CelType::Dyn)]))]),
                ),
                (
                    "template",
                    obj(&[
                        ("metadata", object_meta()),
                        ("spec", obj(&[("containers", CelType::list(container))])),
                    ]),
                ),
            ]),
        ),
        (
            "status",
            obj(&[(
                "conditions",
                CelType::list(obj(&[("lastUpdateTime", CelType::Timestamp)])),
            )]),
        ),
    ])
}

/// `plugincel.BuildRequestType` / `BuildNamespaceType`, the fields reached.
fn env() -> CompileEnv {
    let gvk = named(
        "kubernetes.GroupVersionKind",
        &[("group", s()), ("version", s()), ("kind", s())],
    );
    let user = named(
        "kubernetes.UserInfo",
        &[
            ("username", s()),
            ("groups", CelType::list(s())),
            ("extra", CelType::map(s(), CelType::list(s()))),
        ],
    );
    let request = named(
        "kubernetes.AdmissionRequest",
        &[
            ("operation", s()),
            ("namespace", s()),
            ("dryRun", CelType::Bool),
            ("options", CelType::Dyn),
            ("kind", gvk),
            ("userInfo", user),
        ],
    );
    let namespace = named(
        "kubernetes.Namespace",
        &[
            (
                "metadata",
                named(
                    "kubernetes.NamespaceMetadata",
                    &[("name", s()), ("labels", string_map())],
                ),
            ),
            (
                "spec",
                named(
                    "kubernetes.NamespaceSpec",
                    &[("finalizers", CelType::list(s()))],
                ),
            ),
            (
                "status",
                named("kubernetes.NamespaceStatus", &[("phase", s())]),
            ),
        ],
    );
    let deployment = deployment().assign_type_names("Deployment");
    CompileEnv::new(CelType::Dyn)
        .without_self()
        .with_var("object", deployment.clone())
        .with_var("oldObject", deployment)
        .with_var("request", request)
        .with_var("namespaceObject", namespace)
        .with_var("variables", named("kubernetes.variables", &[]))
        .with_var("authorizer", CelType::Dyn)
}

#[test]
fn diagnostics_match_upstream_type_checker() {
    let env = env();
    let config = CompileConfig::default();
    let mut mismatches = Vec::new();
    for (expr, want) in CORPUS.iter().chain(CONVERSIONS) {
        let got = check_diagnostics(expr, &env, &config)
            .map_or_else(|e| format!("<error: {e}>"), |d| d.to_celgo_string());
        if got != *want {
            mismatches.push(format!("{expr}\n  want: {want:?}\n  got:  {got:?}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} expressions differ:\n{}",
        mismatches.len(),
        CORPUS.len() + CONVERSIONS.len(),
        mismatches.join("\n")
    );
}

/// RC16FB-03-F: bounded rendering is the full rendering when it fits and
/// `None` once it passes the bound, never a cut-off string.
#[test]
fn rendering_within_a_bound_is_whole_or_none() {
    let config = CompileConfig::default();
    let d = check_diagnostics(
        "object.spec.replicas > 'a' || object.spec.paused == 1",
        &env(),
        &config,
    )
    .unwrap();
    let full = d.to_celgo_string();
    assert!(full.matches("ERROR").count() == 2, "{full}");
    assert_eq!(d.to_celgo_string_within(full.len()), Some(full.clone()));
    assert_eq!(d.to_celgo_string_within(usize::MAX), Some(full.clone()));
    assert_eq!(d.to_celgo_string_within(full.len() - 1), None);
    assert_eq!(d.to_celgo_string_within(full.len() / 2), None);
    assert_eq!(d.to_celgo_string_within(0), None);
}

#[test]
fn clean_check_has_no_issues_and_an_output_type() {
    let config = CompileConfig::default();
    let d = check_diagnostics("object.spec.replicas > 1", &env(), &config).unwrap();
    assert!(d.is_empty());
    assert_eq!(d.to_celgo_string(), "");
    assert_eq!(d.output_type(), Some(&CelType::Bool));
    let d = check_diagnostics("object.spec.nope", &env(), &config).unwrap();
    assert_eq!(d.output_type(), None);
}

#[test]
fn type_names_follow_the_field_path() {
    let t = deployment().assign_type_names("Deployment");
    let CelType::Object(root) = &t else {
        panic!("object")
    };
    assert_eq!(root.type_name(), Some("Deployment"));
    let Some(CelType::Object(spec)) = root.field("spec") else {
        panic!("object")
    };
    assert_eq!(spec.type_name(), Some("Deployment.spec"));
    let Some(CelType::Object(template)) = spec.field("template") else {
        panic!("object")
    };
    let Some(CelType::Object(pod)) = template.field("spec") else {
        panic!("object")
    };
    let Some(CelType::List(containers)) = pod.field("containers") else {
        panic!("list")
    };
    let CelType::Object(c) = &containers.elem else {
        panic!("object")
    };
    assert_eq!(
        c.type_name(),
        Some("Deployment.spec.template.spec.containers.@idx")
    );
}

#[test]
fn syntax_errors_are_not_type_check_results() {
    assert!(check_diagnostics("object.spec.(", &env(), &CompileConfig::default()).is_err());
}

#[test]
fn compilation_is_unchanged_by_the_diagnostic_mode() {
    // cel-go rejects these; the ordinary compiler keeps its own (more lenient)
    // rules, so admission-time compilation is not altered by this mode.
    for expr in [
        "object.spec.replicas == 'a'",
        "object.spec.replicas > 1 ? 'a' : 1",
    ] {
        assert!(
            rk_cel::CompiledProgram::compile(expr, &env()).is_ok(),
            "{expr}"
        );
        assert!(
            !check_diagnostics(expr, &env(), &CompileConfig::default())
                .unwrap()
                .is_empty(),
            "{expr}"
        );
    }
}

// (expression, cel-go `Issues.String()`; the random digits of the root type name dropped)
/// RC16FB-03-B: cel-go's type conversion overloads (`common/stdlib`
/// `standard.go` plus the Kubernetes `ip` / `cidr` `string` overloads),
/// upstream v1.37.3 `TypeChecker` output on Deployments (digits stripped).
/// Not covered: `timestamp(null)` / `duration(null)`, which cel-go's literal
/// validators (not the checker) report; `dyn(x)` conversions (rk-cel does
/// not declare cel-go's `dyn` function, a gap that predates rc17); and
/// `string(type(1))`, refused as upstream does but with the argument
/// rendered `type` rather than `type(int)`.
const CONVERSIONS: &[(&str, &str)] = &[
    (
        "bool(object.spec.replicas)",
        "ERROR: <input>:1:5: found no matching overload for 'bool' applied to '(int)'\n | bool(object.spec.replicas)\n | ....^",
    ),
    (
        "bytes(object.spec.replicas)",
        "ERROR: <input>:1:6: found no matching overload for 'bytes' applied to '(int)'\n | bytes(object.spec.replicas)\n | .....^",
    ),
    ("string(object.spec.replicas)", ""),
    ("int(object.metadata.name)", ""),
    ("double(object.spec.replicas)", ""),
    ("uint(object.spec.replicas)", ""),
    ("timestamp(object.spec.replicas)", ""),
    (
        "duration(object.spec.replicas)",
        "ERROR: <input>:1:9: found no matching overload for 'duration' applied to '(int)'\n | duration(object.spec.replicas)\n | ........^",
    ),
    (
        "int(object.spec.paused)",
        "ERROR: <input>:1:4: found no matching overload for 'int' applied to '(bool)'\n | int(object.spec.paused)\n | ...^",
    ),
    (
        "string(object.spec.template)",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(Deployment.spec.template)'\n | string(object.spec.template)\n | ......^",
    ),
    ("type(object) == type(oldObject)", ""),
    ("bool(object.metadata.name)", ""),
    ("bytes(object.metadata.name)", ""),
    (
        "uint(object.metadata.creationTimestamp)",
        "ERROR: <input>:1:5: found no matching overload for 'uint' applied to '(timestamp)'\n | uint(object.metadata.creationTimestamp)\n | ....^",
    ),
    ("int(object.metadata.creationTimestamp)", ""),
    ("string(object.metadata.creationTimestamp)", ""),
    (
        "double(object.metadata.creationTimestamp)",
        "ERROR: <input>:1:7: found no matching overload for 'double' applied to '(timestamp)'\n | double(object.metadata.creationTimestamp)\n | ......^",
    ),
    ("timestamp(object.metadata.name)", ""),
    ("duration(object.metadata.name)", ""),
    ("int(duration('1s'))", ""),
    ("string(object.spec.paused)", ""),
    (
        "double(object.spec.paused)",
        "ERROR: <input>:1:7: found no matching overload for 'double' applied to '(bool)'\n | double(object.spec.paused)\n | ......^",
    ),
    ("bool(object.spec.paused)", ""),
    ("string(duration('1s'))", ""),
    ("uint(object.metadata.name)", ""),
    ("double(object.metadata.name)", ""),
    ("bytes(bytes('a'))", ""),
    ("string(bytes('a'))", ""),
    ("int(1u)", ""),
    ("uint(1.5)", ""),
    ("int(2.5)", ""),
    ("double(1u)", ""),
    ("string(1.5)", ""),
    ("string(1u)", ""),
    ("timestamp(object.metadata.creationTimestamp)", ""),
    ("duration(duration('1s'))", ""),
    (
        "bool(1)",
        "ERROR: <input>:1:5: found no matching overload for 'bool' applied to '(int)'\n | bool(1)\n | ....^",
    ),
    (
        "bytes(object.metadata.labels)",
        "ERROR: <input>:1:6: found no matching overload for 'bytes' applied to '(map(string, string))'\n | bytes(object.metadata.labels)\n | .....^",
    ),
    (
        "string(object.metadata.labels)",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(map(string, string))'\n | string(object.metadata.labels)\n | ......^",
    ),
    ("int(object.spec.strategy.rollingUpdate.maxSurge)", ""),
    ("string(null)", ""),
    (
        "int(object.spec.template.spec.containers)",
        "ERROR: <input>:1:4: found no matching overload for 'int' applied to '(list(Deployment.spec.template.spec.containers.@idx))'\n | int(object.spec.template.spec.containers)\n | ...^",
    ),
    (
        "'x' + string(bool(object.spec.replicas))",
        "ERROR: <input>:1:18: found no matching overload for 'bool' applied to '(int)'\n | 'x' + string(bool(object.spec.replicas))\n | .................^",
    ),
    (
        "bool(null)",
        "ERROR: <input>:1:5: found no matching overload for 'bool' applied to '(null)'\n | bool(null)\n | ....^",
    ),
    ("int(null)", ""),
    (
        "bytes(null)",
        "ERROR: <input>:1:6: found no matching overload for 'bytes' applied to '(null)'\n | bytes(null)\n | .....^",
    ),
    (
        "double(null)",
        "ERROR: <input>:1:7: found no matching overload for 'double' applied to '(null)'\n | double(null)\n | ......^",
    ),
    (
        "uint(null)",
        "ERROR: <input>:1:5: found no matching overload for 'uint' applied to '(null)'\n | uint(null)\n | ....^",
    ),
    (
        "string(quantity('1'))",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(kubernetes.Quantity)'\n | string(quantity('1'))\n | ......^",
    ),
    (
        "string(url('http://a'))",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(kubernetes.URL)'\n | string(url('http://a'))\n | ......^",
    ),
    ("string(ip('1.2.3.4'))", ""),
    ("string(cidr('1.2.3.0/24'))", ""),
    (
        "int(quantity('1'))",
        "ERROR: <input>:1:4: found no matching overload for 'int' applied to '(kubernetes.Quantity)'\n | int(quantity('1'))\n | ...^",
    ),
    (
        "string(semver('1.0.0'))",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(kubernetes.Semver)'\n | string(semver('1.0.0'))\n | ......^",
    ),
    (
        "string(optional.of(1))",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(optional_type(int))'\n | string(optional.of(1))\n | ......^",
    ),
    (
        "int(optional.of(1))",
        "ERROR: <input>:1:4: found no matching overload for 'int' applied to '(optional_type(int))'\n | int(optional.of(1))\n | ...^",
    ),
    (
        "string([1])",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(list(int))'\n | string([1])\n | ......^",
    ),
    (
        "int(true)",
        "ERROR: <input>:1:4: found no matching overload for 'int' applied to '(bool)'\n | int(true)\n | ...^",
    ),
    (
        "string(format.dns1123Label())",
        "ERROR: <input>:1:7: found no matching overload for 'string' applied to '(kubernetes.NamedFormat)'\n | string(format.dns1123Label())\n | ......^",
    ),
    ("string(object.spec.replicas > 1)", ""),
    ("double(object.spec.replicas)", ""),
    (
        "timestamp(1u)",
        "ERROR: <input>:1:10: found no matching overload for 'timestamp' applied to '(uint)'\n | timestamp(1u)\n | .........^",
    ),
    (
        "timestamp(1.5)",
        "ERROR: <input>:1:10: found no matching overload for 'timestamp' applied to '(double)'\n | timestamp(1.5)\n | .........^",
    ),
    (
        "duration(1)",
        "ERROR: <input>:1:9: found no matching overload for 'duration' applied to '(int)'\n | duration(1)\n | ........^",
    ),
    ("string(b'a')", ""),
];

const CORPUS: &[(&str, &str)] = &[
    ("object.spec.replicas > 1", ""),
    (
        "object.spec.replicas > '1'",
        "ERROR: <input>:1:22: found no matching overload for '_>_' applied to '(int, string)'\n | object.spec.replicas > '1'\n | .....................^",
    ),
    (
        "'a' + object.spec.replicas",
        "ERROR: <input>:1:5: found no matching overload for '_+_' applied to '(string, int)'\n | 'a' + object.spec.replicas\n | ....^",
    ),
    (
        "object.spec.replicas + 1.5 > 2",
        "ERROR: <input>:1:22: found no matching overload for '_+_' applied to '(int, double)'\n | object.spec.replicas + 1.5 > 2\n | .....................^",
    ),
    (
        "!object.spec.replicas",
        "ERROR: <input>:1:1: found no matching overload for '!_' applied to '(int)'\n | !object.spec.replicas\n | ^",
    ),
    (
        "-object.metadata.name == 'x'",
        "ERROR: <input>:1:1: found no matching overload for '-_' applied to '(string)'\n | -object.metadata.name == 'x'\n | ^",
    ),
    (
        "object.spec.replicas ? 1 : 2",
        "ERROR: <input>:1:22: found no matching overload for '_?_:_' applied to '(int, int, int)'\n | object.spec.replicas ? 1 : 2\n | .....................^",
    ),
    (
        "object.metadata.name.size() > 'x'",
        "ERROR: <input>:1:29: found no matching overload for '_>_' applied to '(int, string)'\n | object.metadata.name.size() > 'x'\n | ............................^",
    ),
    (
        "object.spec.replicas.size() > 0",
        "ERROR: <input>:1:26: found no matching overload for 'size' applied to 'int.()'\n | object.spec.replicas.size() > 0\n | .........................^",
    ),
    (
        "size(object.spec.replicas) > 0",
        "ERROR: <input>:1:5: found no matching overload for 'size' applied to '(int)'\n | size(object.spec.replicas) > 0\n | ....^",
    ),
    (
        "object.metadata.labels['a'] == 1",
        "ERROR: <input>:1:29: found no matching overload for '_==_' applied to '(string, int)'\n | object.metadata.labels['a'] == 1\n | ............................^",
    ),
    (
        "object.metadata.labels[1] == 'a'",
        "ERROR: <input>:1:23: found no matching overload for '_[_]' applied to '(map(string, string), int)'\n | object.metadata.labels[1] == 'a'\n | ......................^",
    ),
    (
        "object.spec.template.spec.containers.all(c, c.image > 1)",
        "ERROR: <input>:1:53: found no matching overload for '_>_' applied to '(string, int)'\n | object.spec.template.spec.containers.all(c, c.image > 1)\n | ....................................................^",
    ),
    (
        "object.spec.template.spec.containers.exists(c, c.nope == 'x')",
        "ERROR: <input>:1:49: undefined field 'nope'\n | object.spec.template.spec.containers.exists(c, c.nope == 'x')\n | ................................................^",
    ),
    (
        "object.spec.template.spec.containers.map(c, c.name).size() > 'x'",
        "ERROR: <input>:1:60: found no matching overload for '_>_' applied to '(int, string)'\n | object.spec.template.spec.containers.map(c, c.name).size() > 'x'\n | ...........................................................^",
    ),
    (
        "nope == 1",
        "ERROR: <input>:1:1: undeclared reference to 'nope'\n | nope == 1\n | ^",
    ),
    (
        "object.metadata.name.startsWith(1)",
        "ERROR: <input>:1:32: found no matching overload for 'startsWith' applied to 'string.(int)'\n | object.metadata.name.startsWith(1)\n | ...............................^",
    ),
    (
        "object.metadata.name.matches('a') == 1",
        "ERROR: <input>:1:35: found no matching overload for '_==_' applied to '(bool, int)'\n | object.metadata.name.matches('a') == 1\n | ..................................^",
    ),
    (
        "has(object.spec.nope)",
        "ERROR: <input>:1:4: undefined field 'nope'\n | has(object.spec.nope)\n | ...^",
    ),
    (
        "[1, 2].exists(x, x == 'a')",
        "ERROR: <input>:1:20: found no matching overload for '_==_' applied to '(int, string)'\n | [1, 2].exists(x, x == 'a')\n | ...................^",
    ),
    (
        "{'a': 1}['a'] == 'b'",
        "ERROR: <input>:1:15: found no matching overload for '_==_' applied to '(int, string)'\n | {'a': 1}['a'] == 'b'\n | ..............^",
    ),
    ("object.spec.replicas in [1, 2]", ""),
    (
        "'x' in object.spec.replicas",
        "ERROR: <input>:1:5: found no matching overload for '@in' applied to '(string, int)'\n | 'x' in object.spec.replicas\n | ....^",
    ),
    (
        "object.spec.replicas == null",
        "ERROR: <input>:1:22: found no matching overload for '_==_' applied to '(int, null)'\n | object.spec.replicas == null\n | .....................^",
    ),
    (
        "request.operation == 1",
        "ERROR: <input>:1:19: found no matching overload for '_==_' applied to '(string, int)'\n | request.operation == 1\n | ..................^",
    ),
    (
        "request.nope == 'x'",
        "ERROR: <input>:1:8: undefined field 'nope'\n | request.nope == 'x'\n | .......^",
    ),
    (
        "object.spec.paused && object.spec.replicas",
        "ERROR: <input>:1:34: expected type 'bool' but found 'int'\n | object.spec.paused && object.spec.replicas\n | .................................^",
    ),
    (
        "object.spec.replicas > 1 || 'x'",
        "ERROR: <input>:1:29: expected type 'bool' but found 'string'\n | object.spec.replicas > 1 || 'x'\n | ............................^",
    ),
    (
        "variables.foo > 1",
        "ERROR: <input>:1:10: undefined field 'foo'\n | variables.foo > 1\n | .........^",
    ),
    (
        "int(object.metadata.name) > 'x'",
        "ERROR: <input>:1:27: found no matching overload for '_>_' applied to '(int, string)'\n | int(object.metadata.name) > 'x'\n | ..........................^",
    ),
    (
        "string(object.spec.replicas) > 1",
        "ERROR: <input>:1:30: found no matching overload for '_>_' applied to '(string, int)'\n | string(object.spec.replicas) > 1\n | .............................^",
    ),
    (
        "duration('1s') > 1",
        "ERROR: <input>:1:16: found no matching overload for '_>_' applied to '(duration, int)'\n | duration('1s') > 1\n | ...............^",
    ),
    (
        "timestamp(object.metadata.creationTimestamp) > 1",
        "ERROR: <input>:1:46: found no matching overload for '_>_' applied to '(timestamp, int)'\n | timestamp(object.metadata.creationTimestamp) > 1\n | .............................................^",
    ),
    (
        "object.metadata.creationTimestamp > 1",
        "ERROR: <input>:1:35: found no matching overload for '_>_' applied to '(timestamp, int)'\n | object.metadata.creationTimestamp > 1\n | ..................................^",
    ),
    ("object.spec.strategy.rollingUpdate.maxSurge > 1", ""),
    (
        "object.spec.template.spec.containers[0].resources.limits['cpu'] > 1",
        "ERROR: <input>:1:50: undefined field 'limits'\n | object.spec.template.spec.containers[0].resources.limits['cpu'] > 1\n | .................................................^",
    ),
    (
        "object.spec.selector.matchLabels.size() > 'a'",
        "ERROR: <input>:1:41: found no matching overload for '_>_' applied to '(int, string)'\n | object.spec.selector.matchLabels.size() > 'a'\n | ........................................^",
    ),
    (
        "object.spec.replicas > 1 && object.spec.x > 1 && object.spec.y > 1",
        "ERROR: <input>:1:40: undefined field 'x'\n | object.spec.replicas > 1 && object.spec.x > 1 && object.spec.y > 1\n | .......................................^\nERROR: <input>:1:61: undefined field 'y'\n | object.spec.replicas > 1 && object.spec.x > 1 && object.spec.y > 1\n | ............................................................^",
    ),
    (
        "authorizer.group('apps').resource('deployments').check('create').allowed() == 1",
        "ERROR: <input>:1:76: found no matching overload for '_==_' applied to '(bool, int)'\n | authorizer.group('apps').resource('deployments').check('create').allowed() == 1\n | ...........................................................................^",
    ),
    (
        "params.x == 1",
        "ERROR: <input>:1:1: undeclared reference to 'params'\n | params.x == 1\n | ^",
    ),
    (
        "namespaceObject.metadata.name == 1",
        "ERROR: <input>:1:31: found no matching overload for '_==_' applied to '(string, int)'\n | namespaceObject.metadata.name == 1\n | ..............................^",
    ),
    (
        "oldObject.spec.replicas > '1'",
        "ERROR: <input>:1:25: found no matching overload for '_>_' applied to '(int, string)'\n | oldObject.spec.replicas > '1'\n | ........................^",
    ),
    (
        "object.spec.replicas > 1 ? 'a' : 1",
        "ERROR: <input>:1:26: found no matching overload for '_?_:_' applied to '(bool, string, int)'\n | object.spec.replicas > 1 ? 'a' : 1\n | .........................^",
    ),
    ("type(object.spec.replicas) == string", ""),
    (
        "object.spec.replicas / 0.5 > 1",
        "ERROR: <input>:1:22: found no matching overload for '_/_' applied to '(int, double)'\n | object.spec.replicas / 0.5 > 1\n | .....................^",
    ),
    (
        "object.metadata.name + 1 == 'a'",
        "ERROR: <input>:1:22: found no matching overload for '_+_' applied to '(string, int)'\n | object.metadata.name + 1 == 'a'\n | .....................^",
    ),
    (
        "1 + 2 + 'a' == 3",
        "ERROR: <input>:1:7: found no matching overload for '_+_' applied to '(int, string)'\n | 1 + 2 + 'a' == 3\n | ......^",
    ),
    (
        "object.spec.replicas == 1.0",
        "ERROR: <input>:1:22: found no matching overload for '_==_' applied to '(int, double)'\n | object.spec.replicas == 1.0\n | .....................^",
    ),
    (
        "object.spec.replicas == 1u",
        "ERROR: <input>:1:22: found no matching overload for '_==_' applied to '(int, uint)'\n | object.spec.replicas == 1u\n | .....................^",
    ),
    ("object.spec.replicas < 1u", ""),
    ("object.spec.selector == null", ""),
    (
        "object.metadata.labels == null",
        "ERROR: <input>:1:24: found no matching overload for '_==_' applied to '(map(string, string), null)'\n | object.metadata.labels == null\n | .......................^",
    ),
    (
        "object.spec.template.spec.containers == null",
        "ERROR: <input>:1:38: found no matching overload for '_==_' applied to '(list(Deployment.spec.template.spec.containers.@idx), null)'\n | object.spec.template.spec.containers == null\n | .....................................^",
    ),
    ("object.metadata.creationTimestamp == null", ""),
    (
        "object.spec.replicas > 1 ? null : 1",
        "ERROR: <input>:1:26: found no matching overload for '_?_:_' applied to '(bool, null, int)'\n | object.spec.replicas > 1 ? null : 1\n | .........................^",
    ),
    ("object.spec.replicas > 1 ? object.spec : null", ""),
    (
        "[1] == ['a']",
        "ERROR: <input>:1:5: found no matching overload for '_==_' applied to '(list(int), list(string))'\n | [1] == ['a']\n | ....^",
    ),
    (
        "object.metadata.labels == {'a': 1}",
        "ERROR: <input>:1:24: found no matching overload for '_==_' applied to '(map(string, string), map(string, int))'\n | object.metadata.labels == {'a': 1}\n | .......................^",
    ),
    (
        "object.spec.replicas > 1 ? [1] : ['a']",
        "ERROR: <input>:1:26: found no matching overload for '_?_:_' applied to '(bool, list(int), list(string))'\n | object.spec.replicas > 1 ? [1] : ['a']\n | .........................^",
    ),
    ("object.spec.strategy.rollingUpdate.maxSurge == 'a'", ""),
    ("object.spec.strategy.rollingUpdate.maxSurge + 1 > 1", ""),
    (
        "object.spec == object.metadata",
        "ERROR: <input>:1:13: found no matching overload for '_==_' applied to '(Deployment.spec, Deployment.metadata)'\n | object.spec == object.metadata\n | ............^",
    ),
    (
        "object.spec.replicas.foo",
        "ERROR: <input>:1:21: type 'int' does not support field selection\n | object.spec.replicas.foo\n | ....................^",
    ),
    (
        "object.metadata.name.foo == 1",
        "ERROR: <input>:1:21: type 'string' does not support field selection\n | object.metadata.name.foo == 1\n | ....................^",
    ),
    (
        "object.spec.template.spec.containers.all(c, c.image)",
        "ERROR: <input>:1:46: expected type 'bool' but found 'string'\n | object.spec.template.spec.containers.all(c, c.image)\n | .............................................^",
    ),
    (
        "1.all(x, x)",
        "ERROR: <input>:1:1: expression of type 'int' cannot be range of a comprehension (must be list, map, or dynamic)\n | 1.all(x, x)\n | ^",
    ),
    (
        "object.spec.replicas.all(x, true)",
        "ERROR: <input>:1:12: expression of type 'int' cannot be range of a comprehension (must be list, map, or dynamic)\n | object.spec.replicas.all(x, true)\n | ...........^",
    ),
    (
        "object.spec.template.spec.containers.filter(c, 1).size() > 0",
        "ERROR: <input>:1:44: found no matching overload for '_?_:_' applied to '(int, list(Deployment.spec.template.spec.containers.@idx), list(Deployment.spec.template.spec.containers.@idx))'\n | object.spec.template.spec.containers.filter(c, 1).size() > 0\n | ...........................................^",
    ),
    (
        "foo(1)",
        "ERROR: <input>:1:4: undeclared reference to 'foo'\n | foo(1)\n | ...^",
    ),
    (
        "object.metadata.name.foo()",
        "ERROR: <input>:1:25: undeclared reference to 'foo'\n | object.metadata.name.foo()\n | ........................^",
    ),
    (
        "size(1, 2)",
        "ERROR: <input>:1:5: found no matching overload for 'size' applied to '(int, int)'\n | size(1, 2)\n | ....^",
    ),
    (
        "'a'.size(1)",
        "ERROR: <input>:1:9: found no matching overload for 'size' applied to 'string.(int)'\n | 'a'.size(1)\n | ........^",
    ),
    (
        "object.spec.replicas > 1 && 1 && 'a'",
        "ERROR: <input>:1:29: expected type 'bool' but found 'int'\n | object.spec.replicas > 1 && 1 && 'a'\n | ............................^\nERROR: <input>:1:34: expected type 'bool' but found 'string'\n | object.spec.replicas > 1 && 1 && 'a'\n | .................................^",
    ),
    (
        "!(object.spec.replicas)",
        "ERROR: <input>:1:1: found no matching overload for '!_' applied to '(int)'\n | !(object.spec.replicas)\n | ^",
    ),
    (
        "object.metadata.labels.a == 1",
        "ERROR: <input>:1:26: found no matching overload for '_==_' applied to '(string, int)'\n | object.metadata.labels.a == 1\n | .........................^",
    ),
    (
        "object.metadata.labels['a'].size() == 'x'",
        "ERROR: <input>:1:36: found no matching overload for '_==_' applied to '(int, string)'\n | object.metadata.labels['a'].size() == 'x'\n | ...................................^",
    ),
    (
        "object.spec.template.spec.containers[0] == 1",
        "ERROR: <input>:1:41: found no matching overload for '_==_' applied to '(Deployment.spec.template.spec.containers.@idx, int)'\n | object.spec.template.spec.containers[0] == 1\n | ........................................^",
    ),
    (
        "object.spec.template.spec.containers['a'] == 1",
        "ERROR: <input>:1:37: found no matching overload for '_[_]' applied to '(list(Deployment.spec.template.spec.containers.@idx), string)'\n | object.spec.template.spec.containers['a'] == 1\n | ....................................^",
    ),
    (
        "object.metadata.name[0] == 'a'",
        "ERROR: <input>:1:21: found no matching overload for '_[_]' applied to '(string, int)'\n | object.metadata.name[0] == 'a'\n | ....................^",
    ),
    ("int('1') == 1 && double(1) == 1.0 && uint(1) == 1u", ""),
    (
        "object.metadata.name.matches(1)",
        "ERROR: <input>:1:29: found no matching overload for 'matches' applied to 'string.(int)'\n | object.metadata.name.matches(1)\n | ............................^",
    ),
    ("object.metadata.name in object.metadata.labels", ""),
    (
        "1 in object.metadata.labels",
        "ERROR: <input>:1:3: found no matching overload for '@in' applied to '(int, map(string, string))'\n | 1 in object.metadata.labels\n | ..^",
    ),
    (
        "'x' in object.spec.template.spec.containers",
        "ERROR: <input>:1:5: found no matching overload for '@in' applied to '(string, list(Deployment.spec.template.spec.containers.@idx))'\n | 'x' in object.spec.template.spec.containers\n | ....^",
    ),
    (
        "-1u",
        "ERROR: <input>:1:1: found no matching overload for '-_' applied to '(uint)'\n | -1u\n | ^",
    ),
    (
        "object.spec.replicas % 2.0 == 0",
        "ERROR: <input>:1:22: found no matching overload for '_%_' applied to '(int, double)'\n | object.spec.replicas % 2.0 == 0\n | .....................^",
    ),
    ("object.metadata.generation > 1", ""),
    ("object.spec.replicas == object.metadata.generation", ""),
    (
        "has(object.spec.replicas.x)",
        "ERROR: <input>:1:4: type 'int' does not support field selection\n | has(object.spec.replicas.x)\n | ...^",
    ),
    (
        "object.metadata.name.lowerAscii() == 1",
        "ERROR: <input>:1:35: found no matching overload for '_==_' applied to '(string, int)'\n | object.metadata.name.lowerAscii() == 1\n | ..................................^",
    ),
    (
        "object.metadata.name.split(',').size() == 'a'",
        "ERROR: <input>:1:40: found no matching overload for '_==_' applied to '(int, string)'\n | object.metadata.name.split(',').size() == 'a'\n | .......................................^",
    ),
    (
        "object.metadata.managedFields.exists(f, f.time > 1)",
        "ERROR: <input>:1:48: found no matching overload for '_>_' applied to '(timestamp, int)'\n | object.metadata.managedFields.exists(f, f.time > 1)\n | ...............................................^",
    ),
    (
        "quantity('1').isGreaterThan(1)",
        "ERROR: <input>:1:28: found no matching overload for 'isGreaterThan' applied to 'kubernetes.Quantity.(int)'\n | quantity('1').isGreaterThan(1)\n | ...........................^",
    ),
    (
        "object.metadata.name.contains('a', 'b')",
        "ERROR: <input>:1:30: found no matching overload for 'contains' applied to 'string.(string, string)'\n | object.metadata.name.contains('a', 'b')\n | .............................^",
    ),
    (
        "object.spec['replicas'] == 1",
        "ERROR: <input>:1:12: found no matching overload for '_[_]' applied to '(Deployment.spec, string)'\n | object.spec['replicas'] == 1\n | ...........^",
    ),
    (
        "size(object.spec) == 1",
        "ERROR: <input>:1:5: found no matching overload for 'size' applied to '(Deployment.spec)'\n | size(object.spec) == 1\n | ....^",
    ),
    (
        "object.spec.size() == 1",
        "ERROR: <input>:1:17: found no matching overload for 'size' applied to 'Deployment.spec.()'\n | object.spec.size() == 1\n | ................^",
    ),
    (
        "object.metadata.labels.size() == 'a'",
        "ERROR: <input>:1:31: found no matching overload for '_==_' applied to '(int, string)'\n | object.metadata.labels.size() == 'a'\n | ..............................^",
    ),
    (
        "object.metadata.labels.all(k, k == 1)",
        "ERROR: <input>:1:33: found no matching overload for '_==_' applied to '(string, int)'\n | object.metadata.labels.all(k, k == 1)\n | ................................^",
    ),
    (
        "object.spec.replicas in object.metadata.labels",
        "ERROR: <input>:1:22: found no matching overload for '@in' applied to '(int, map(string, string))'\n | object.spec.replicas in object.metadata.labels\n | .....................^",
    ),
    ("object.spec.strategy.rollingUpdate.maxSurge ? 1 : 2", ""),
    (
        "request.userInfo.username == 1",
        "ERROR: <input>:1:27: found no matching overload for '_==_' applied to '(string, int)'\n | request.userInfo.username == 1\n | ..........................^",
    ),
    (
        "request.userInfo.groups.exists(g, g == 1)",
        "ERROR: <input>:1:37: found no matching overload for '_==_' applied to '(string, int)'\n | request.userInfo.groups.exists(g, g == 1)\n | ....................................^",
    ),
    (
        "request.namespace == 1",
        "ERROR: <input>:1:19: found no matching overload for '_==_' applied to '(string, int)'\n | request.namespace == 1\n | ..................^",
    ),
    (
        "request.kind.group == 1",
        "ERROR: <input>:1:20: found no matching overload for '_==_' applied to '(string, int)'\n | request.kind.group == 1\n | ...................^",
    ),
    (
        "request.dryRun == 1",
        "ERROR: <input>:1:16: found no matching overload for '_==_' applied to '(bool, int)'\n | request.dryRun == 1\n | ...............^",
    ),
    ("request.options == 1", ""),
    (
        "request.object == 1",
        "ERROR: <input>:1:8: undefined field 'object'\n | request.object == 1\n | .......^",
    ),
    (
        "request.userInfo.extra['a'] == 1",
        "ERROR: <input>:1:29: found no matching overload for '_==_' applied to '(list(string), int)'\n | request.userInfo.extra['a'] == 1\n | ............................^",
    ),
    (
        "namespaceObject.spec.finalizers == 1",
        "ERROR: <input>:1:33: found no matching overload for '_==_' applied to '(list(string), int)'\n | namespaceObject.spec.finalizers == 1\n | ................................^",
    ),
    (
        "namespaceObject.status.phase == 1",
        "ERROR: <input>:1:30: found no matching overload for '_==_' applied to '(string, int)'\n | namespaceObject.status.phase == 1\n | .............................^",
    ),
    (
        "namespaceObject.metadata.labels == 1",
        "ERROR: <input>:1:33: found no matching overload for '_==_' applied to '(map(string, string), int)'\n | namespaceObject.metadata.labels == 1\n | ................................^",
    ),
    (
        "object.spec.template.spec.containers.exists_one(c, c.name)",
        "ERROR: <input>:1:48: found no matching overload for '_?_:_' applied to '(string, int, int)'\n | object.spec.template.spec.containers.exists_one(c, c.name)\n | ...............................................^",
    ),
    (
        "object.spec.template.spec.containers.map(c, c.name, c.image)",
        "ERROR: <input>:1:41: found no matching overload for '_?_:_' applied to '(string, list(string), list(string))'\n | object.spec.template.spec.containers.map(c, c.name, c.image)\n | ........................................^",
    ),
    (
        "object.spec.template.spec.containers.map(c, 1, c.image)",
        "ERROR: <input>:1:41: found no matching overload for '_?_:_' applied to '(int, list(string), list(string))'\n | object.spec.template.spec.containers.map(c, 1, c.image)\n | ........................................^",
    ),
    (
        "[1,2].map(x, x) == ['a']",
        "ERROR: <input>:1:17: found no matching overload for '_==_' applied to '(list(int), list(string))'\n | [1,2].map(x, x) == ['a']\n | ................^",
    ),
    (
        "object.spec.replicas > 1 ? 'a' : 'b' == 1",
        "ERROR: <input>:1:38: found no matching overload for '_==_' applied to '(string, int)'\n | object.spec.replicas > 1 ? 'a' : 'b' == 1\n | .....................................^",
    ),
    ("object.spec.minReadySeconds < object.spec.replicas", ""),
    (
        "object.status.conditions.exists(c, c.lastUpdateTime == 1)",
        "ERROR: <input>:1:53: found no matching overload for '_==_' applied to '(timestamp, int)'\n | object.status.conditions.exists(c, c.lastUpdateTime == 1)\n | ....................................................^",
    ),
    ("object.metadata.deletionGracePeriodSeconds == 1", ""),
    (
        "object.metadata.ownerReferences[0].controller == 1",
        "ERROR: <input>:1:47: found no matching overload for '_==_' applied to '(bool, int)'\n | object.metadata.ownerReferences[0].controller == 1\n | ..............................................^",
    ),
    (
        "object.apiVersion == 1",
        "ERROR: <input>:1:19: found no matching overload for '_==_' applied to '(string, int)'\n | object.apiVersion == 1\n | ..................^",
    ),
    (
        "object.kind == 1",
        "ERROR: <input>:1:13: found no matching overload for '_==_' applied to '(string, int)'\n | object.kind == 1\n | ............^",
    ),
    (
        "1 + 'a' + 2.0",
        "ERROR: <input>:1:3: found no matching overload for '_+_' applied to '(int, string)'\n | 1 + 'a' + 2.0\n | ..^",
    ),
    (
        "'a' == 1 || 'b' == 2",
        "ERROR: <input>:1:5: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 || 'b' == 2\n | ....^\nERROR: <input>:1:17: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 || 'b' == 2\n | ................^",
    ),
    ("duration('1s') == null", ""),
    (
        "optional.of(1) == 1",
        "ERROR: <input>:1:16: found no matching overload for '_==_' applied to '(optional_type(int), int)'\n | optional.of(1) == 1\n | ...............^",
    ),
    (
        "object.?spec.?replicas == 1",
        "ERROR: <input>:1:24: found no matching overload for '_==_' applied to '(optional_type(int), int)'\n | object.?spec.?replicas == 1\n | .......................^",
    ),
    (
        "object.spec.template.metadata.annotations['a'] == 1",
        "ERROR: <input>:1:48: found no matching overload for '_==_' applied to '(string, int)'\n | object.spec.template.metadata.annotations['a'] == 1\n | ...............................................^",
    ),
    (
        "'a' == 1 && 'b' == 2",
        "ERROR: <input>:1:5: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 && 'b' == 2\n | ....^\nERROR: <input>:1:17: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 && 'b' == 2\n | ................^",
    ),
    (
        "['a' == 1, 'b' == 2].size() > 0",
        "ERROR: <input>:1:6: found no matching overload for '_==_' applied to '(string, int)'\n | ['a' == 1, 'b' == 2].size() > 0\n | .....^\nERROR: <input>:1:16: found no matching overload for '_==_' applied to '(string, int)'\n | ['a' == 1, 'b' == 2].size() > 0\n | ...............^",
    ),
    (
        "'a' == 1 ? 1 : ('b' == 2 ? 1 : 2)",
        "ERROR: <input>:1:5: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 ? 1 : ('b' == 2 ? 1 : 2)\n | ....^\nERROR: <input>:1:21: found no matching overload for '_==_' applied to '(string, int)'\n | 'a' == 1 ? 1 : ('b' == 2 ? 1 : 2)\n | ....................^",
    ),
    (
        "'a' > 1 || 'b' > 2",
        "ERROR: <input>:1:5: found no matching overload for '_>_' applied to '(string, int)'\n | 'a' > 1 || 'b' > 2\n | ....^\nERROR: <input>:1:16: found no matching overload for '_>_' applied to '(string, int)'\n | 'a' > 1 || 'b' > 2\n | ...............^",
    ),
    (
        "'a' + 1 == 'b' + 2",
        "ERROR: <input>:1:5: found no matching overload for '_+_' applied to '(string, int)'\n | 'a' + 1 == 'b' + 2\n | ....^\nERROR: <input>:1:16: found no matching overload for '_+_' applied to '(string, int)'\n | 'a' + 1 == 'b' + 2\n | ...............^",
    ),
    (
        "'b' == 2 || object.spec.x == 1",
        "ERROR: <input>:1:5: found no matching overload for '_==_' applied to '(string, int)'\n | 'b' == 2 || object.spec.x == 1\n | ....^\nERROR: <input>:1:24: undefined field 'x'\n | 'b' == 2 || object.spec.x == 1\n | .......................^",
    ),
    (
        "(1 == 'a') == ('b' == 2)",
        "ERROR: <input>:1:4: found no matching overload for '_==_' applied to '(int, string)'\n | (1 == 'a') == ('b' == 2)\n | ...^\nERROR: <input>:1:20: found no matching overload for '_==_' applied to '(string, int)'\n | (1 == 'a') == ('b' == 2)\n | ...................^",
    ),
    (
        "object.spec.x == 1 || object.spec.y == 1",
        "ERROR: <input>:1:12: undefined field 'x'\n | object.spec.x == 1 || object.spec.y == 1\n | ...........^\nERROR: <input>:1:34: undefined field 'y'\n | object.spec.x == 1 || object.spec.y == 1\n | .................................^",
    ),
    (
        "1 || 'a'",
        "ERROR: <input>:1:1: expected type 'bool' but found 'int'\n | 1 || 'a'\n | ^\nERROR: <input>:1:6: expected type 'bool' but found 'string'\n | 1 || 'a'\n | .....^",
    ),
    (
        "[1, 'a'].size() > 0",
        "ERROR: <input>:1:5: expected type 'int' but found 'string'\n | [1, 'a'].size() > 0\n | ....^",
    ),
    (
        "[1, 'a', 2.0].size() > 0",
        "ERROR: <input>:1:5: expected type 'int' but found 'string'\n | [1, 'a', 2.0].size() > 0\n | ....^",
    ),
    (
        "{'a': 1, 'b': 'c'}.size() > 0",
        "ERROR: <input>:1:15: expected type 'int' but found 'string'\n | {'a': 1, 'b': 'c'}.size() > 0\n | ..............^",
    ),
    (
        "{'a': 1, 2: 3}.size() > 0",
        "ERROR: <input>:1:10: expected type 'string' but found 'int'\n | {'a': 1, 2: 3}.size() > 0\n | .........^",
    ),
    (
        "[1, null].size() > 0",
        "ERROR: <input>:1:5: expected type 'int' but found 'null'\n | [1, null].size() > 0\n | ....^",
    ),
    (
        "[object.spec, null].size() > 0",
        "ERROR: <input>:1:15: expected type 'Deployment.spec' but found 'null'\n | [object.spec, null].size() > 0\n | ..............^",
    ),
    (
        "[1] + ['a'] == []",
        "ERROR: <input>:1:5: found no matching overload for '_+_' applied to '(list(int), list(string))'\n | [1] + ['a'] == []\n | ....^",
    ),
    ("[] + [1] == [1]", ""),
    (
        "[1, object.spec.strategy.rollingUpdate.maxSurge].size() > 0",
        "ERROR: <input>:1:39: expected type 'int' but found 'dyn'\n | [1, object.spec.strategy.rollingUpdate.maxSurge].size() > 0\n | ......................................^",
    ),
    (
        "object.metadata.name.size() == 1 && object.spec.template.spec.containers.all(c, c.ports.all(p, p.containerPort > 'a'))",
        "ERROR: <input>:1:112: found no matching overload for '_>_' applied to '(int, string)'\n | object.metadata.name.size() == 1 && object.spec.template.spec.containers.all(c, c.ports.all(p, p.containerPort > 'a'))\n | ...............................................................................................................^",
    ),
    (
        "lists.foo(1)",
        "ERROR: <input>:1:1: undeclared reference to 'lists' (did you mean 'list'?)\n | lists.foo(1)\n | ^\nERROR: <input>:1:10: undeclared reference to 'foo'\n | lists.foo(1)\n | .........^",
    ),
    (
        "object.foo(1)",
        "ERROR: <input>:1:11: undeclared reference to 'foo'\n | object.foo(1)\n | ..........^",
    ),
    (
        "object.metadata.labels.exists(k, v, v == 1)",
        "ERROR: <input>:1:39: found no matching overload for '_==_' applied to '(string, int)'\n | object.metadata.labels.exists(k, v, v == 1)\n | ......................................^",
    ),
    (
        "object.spec.template.spec.containers.all(i, c, c.name == 1)",
        "ERROR: <input>:1:55: found no matching overload for '_==_' applied to '(string, int)'\n | object.spec.template.spec.containers.all(i, c, c.name == 1)\n | ......................................................^",
    ),
    (
        "true ? object.spec : object.metadata",
        "ERROR: <input>:1:6: found no matching overload for '_?_:_' applied to '(bool, Deployment.spec, Deployment.metadata)'\n | true ? object.spec : object.metadata\n | .....^",
    ),
    (
        "x.y.z",
        "ERROR: <input>:1:1: undeclared reference to 'x'\n | x.y.z\n | ^",
    ),
    (
        "objct.spec.replicas > 1",
        "ERROR: <input>:1:1: undeclared reference to 'objct' (did you mean 'object'?)\n | objct.spec.replicas > 1\n | ^",
    ),
    (
        "optional.off(1) == 1",
        "ERROR: <input>:1:13: undeclared reference to 'optional.off' (did you mean 'optional.of'?)\n | optional.off(1) == 1\n | ............^",
    ),
    (
        "set.contains([1], [1])",
        "ERROR: <input>:1:13: undeclared reference to 'set.contains' (did you mean 'sets.contains'?)\n | set.contains([1], [1])\n | ............^",
    ),
    (
        "optional.none == 1",
        "ERROR: <input>:1:9: undeclared reference to 'optional.none'\n | optional.none == 1\n | ........^",
    ),
    (
        "object.metadata.name.lowerAsci() == 'a'",
        "ERROR: <input>:1:31: undeclared reference to 'lowerAsci' (did you mean 'lowerAscii'?)\n | object.metadata.name.lowerAsci() == 'a'\n | ..............................^",
    ),
];
