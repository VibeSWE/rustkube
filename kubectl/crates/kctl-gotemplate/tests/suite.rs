//! Golden go-template verification and edge-case tests for `kctl-gotemplate`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::fs;
use std::path::Path;

use kctl_dyndoc::{DynDoc, ParseLimits, ScratchBuf, encode_node_json, parse_json};
use kctl_gotemplate::{EvalOptions, GoTemplate, TemplateError, TemplateErrorKind};

fn parse_doc(json: &str) -> DynDoc {
    parse_json(json.as_bytes(), ParseLimits::default()).expect("parse test document")
}

fn render_with(template: &str, doc: &DynDoc, opts: EvalOptions) -> Result<String, TemplateError> {
    let compiled =
        GoTemplate::parse(template).unwrap_or_else(|err| panic!("parse `{template}`: {err}"));
    let mut out = ScratchBuf::new();
    compiled.render(doc, opts, &mut out)?;
    Ok(out.as_str().to_owned())
}

fn render(template: &str, doc: &DynDoc) -> String {
    render_with(template, doc, EvalOptions::default())
        .unwrap_or_else(|err| panic!("render `{template}`: {err}"))
}

fn cases_doc() -> DynDoc {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/query/cases.json");
    let text = fs::read_to_string(&path).expect("read query golden cases.json");
    parse_json(text.as_bytes(), ParseLimits::default()).expect("parse cases.json")
}

fn load_fixture(cases: &DynDoc, name: &str) -> DynDoc {
    let root = cases.root();
    let fixtures = cases.get_field(root, "fixtures").expect("fixtures field");
    let fixture_id = cases
        .get_field(fixtures, name)
        .unwrap_or_else(|| panic!("missing fixture {name}"));
    let mut buffer = ScratchBuf::new();
    encode_node_json(cases, fixture_id, &mut buffer).expect("encode fixture JSON");
    parse_json(buffer.as_slice(), ParseLimits::default()).expect("parse fixture JSON")
}

#[test]
fn golden_go_template_cases_all_match() {
    let cases = cases_doc();
    let root = cases.root();
    let cases_id = cases.get_field(root, "cases").expect("cases field");
    let case_ids = cases.array(cases_id).expect("cases array");
    let mut tested = 0usize;
    for &case_id in case_ids {
        let mode = cases
            .get_field(case_id, "mode")
            .and_then(|id| cases.as_str(id));
        if mode != Some("go-template") {
            continue;
        }
        let name = cases
            .get_field(case_id, "name")
            .and_then(|id| cases.as_str(id))
            .expect("case name");
        let fixture = cases
            .get_field(case_id, "fixture")
            .and_then(|id| cases.as_str(id))
            .expect("case fixture");
        let template = cases
            .get_field(case_id, "template")
            .and_then(|id| cases.as_str(id))
            .expect("case template");
        let expected = cases
            .get_field(case_id, "expected")
            .and_then(|id| cases.as_str(id))
            .expect("case expected");
        let doc = load_fixture(&cases, fixture);
        let compiled =
            GoTemplate::parse(template).unwrap_or_else(|err| panic!("parse {name}: {err}"));
        let mut out = ScratchBuf::new();
        compiled
            .render(&doc, EvalOptions::default(), &mut out)
            .unwrap_or_else(|err| panic!("render {name}: {err}"));
        assert_eq!(out.as_str(), expected, "golden go-template case {name}");
        tested += 1;
    }
    assert!(
        tested >= 4,
        "expected at least 4 go-template golden cases, tested {tested}"
    );
}

#[test]
fn pipelines_variables_comments_and_trimming() {
    let doc = parse_doc(r#"{"metadata":{"name":"pod-a"},"n":2}"#);
    assert_eq!(
        render(r#"{{.metadata.name | printf "%s!"}}"#, &doc),
        "pod-a!"
    );
    assert_eq!(render("a  {{- .metadata.name -}}  b", &doc), "apod-ab");
    assert_eq!(render("x {{- /* comment */ -}} y", &doc), "xy");
    assert_eq!(
        render("{{$x := .metadata.name}}{{$x}} {{$x = .n}}{{$x}}", &doc),
        "pod-a 2"
    );
    assert_eq!(
        render(r#"{{printf "%s|%d|%.1f" "a\nb" -3 2.5}}"#, &doc),
        "a\nb|-3|2.5"
    );
    assert_eq!(render("{{`raw \\n`}}", &doc), "raw \\n");
    assert_eq!(render("{{'A'}}", &doc), "65");
}

#[test]
fn conditionals_with_and_else_if() {
    let doc = parse_doc(r#"{"a":2,"b":0,"c":"hi","obj":{"x":"yes"},"empty":[]}"#);
    assert_eq!(
        render(
            r#"{{if eq .a 1}}one{{else if eq .a 2}}two{{else}}other{{end}}"#,
            &doc
        ),
        "two"
    );
    assert_eq!(
        render(r#"{{if .b}}truthy{{else}}falsy{{end}}"#, &doc),
        "falsy"
    );
    assert_eq!(
        render(r#"{{with .obj}}{{.x}}{{else}}none{{end}}"#, &doc),
        "yes"
    );
    assert_eq!(render(r#"{{with .b}}x{{else}}{{.a}}{{end}}"#, &doc), "2");
    assert_eq!(render(r#"{{if $v := .a}}val={{$v}}{{end}}"#, &doc), "val=2");
    assert_eq!(render(r#"{{with $w := .obj}}{{$w.x}}{{end}}"#, &doc), "yes");
    assert_eq!(render(r#"{{if .empty}}yes{{else}}no{{end}}"#, &doc), "no");
    assert_eq!(render(r#"{{not .b}}/{{not .a}}"#, &doc), "true/false");
}

#[test]
fn range_arrays_maps_else_break_continue() {
    let doc = parse_doc(
        r#"{
            "title":"T",
            "count":3,
            "items":[{"name":"a"},{"name":"b"},{"name":"c"}],
            "labels":{"z":"last","a":"first","m":"mid"},
            "empty":[]
        }"#,
    );
    assert_eq!(
        render(r#"{{range .items}}{{.name}},{{end}}"#, &doc),
        "a,b,c,"
    );
    assert_eq!(
        render(
            r#"{{range $i, $v := .items}}{{if $i}};{{end}}{{$i}}={{$v.name}}{{end}}"#,
            &doc
        ),
        "0=a;1=b;2=c"
    );
    assert_eq!(
        render(r#"{{range $v := .items}}{{$v.name}}{{end}}"#, &doc),
        "abc"
    );
    assert_eq!(
        render(r#"{{range $k, $v := .labels}}{{$k}}={{$v}};{{end}}"#, &doc),
        "a=first;m=mid;z=last;"
    );
    assert_eq!(
        render(
            r#"{{range .items}}{{if eq .name "b"}}{{break}}{{end}}{{.name}}{{end}}"#,
            &doc
        ),
        "a"
    );
    assert_eq!(
        render(
            r#"{{range .items}}{{if eq .name "b"}}{{continue}}{{end}}{{.name}}{{end}}"#,
            &doc
        ),
        "ac"
    );
    assert_eq!(
        render(r#"{{range .empty}}x{{else}}empty{{end}}"#, &doc),
        "empty"
    );
    assert_eq!(render(r#"{{range .count}}{{.}},{{end}}"#, &doc), "0,1,2,");
    assert_eq!(
        render(r#"{{range $i := .count}}{{$i}},{{end}}"#, &doc),
        "0,1,2,"
    );
    assert_eq!(
        render(r#"{{range .items}}{{$.title}}:{{.name}},{{end}}"#, &doc),
        "T:a,T:b,T:c,"
    );
    assert_eq!(
        render(
            r#"{{range $i := .items}}{{if eq $i.name "c"}}{{break}}{{end}}{{$i.name}}{{end}}"#,
            &doc
        ),
        "ab"
    );
}

#[test]
fn define_template_block_and_scope() {
    let doc = parse_doc(r#"{"user":{"name":"ada"},"title":"root"}"#);
    assert_eq!(
        render(
            r#"{{define "greet"}}hi {{.name}}{{end}}{{template "greet" .user}}"#,
            &doc
        ),
        "hi ada"
    );
    assert_eq!(
        render(
            r#"{{define "root"}}{{$.name}}{{end}}{{template "root" .user}}"#,
            &doc
        ),
        "ada"
    );
    assert_eq!(
        render(r#"{{block "tpl" .}}default-{{.title}}{{end}}"#, &doc),
        "default-root"
    );
    assert_eq!(
        render(
            r#"{{define "outer"}}[{{define "inner"}}in{{end}}{{template "inner"}}]{{end}}{{template "outer"}}"#,
            &doc
        ),
        "[in]"
    );
    assert!(
        GoTemplate::parse(r#"{{template "missing" .}}"#)
            .expect("parse")
            .render(&doc, EvalOptions::default(), &mut ScratchBuf::new())
            .is_err()
    );
}

#[test]
fn builtin_functions_and_sequences() {
    let doc = parse_doc(
        r#"{
            "s":"hi",
            "n":3,
            "f":1.5,
            "ok":true,
            "arr":["a","b","c"],
            "obj":{"k":"v","k2":"v2"},
            "b64":"aGVsbG8=",
            "enc":"cHE="
        }"#,
    );
    assert_eq!(
        render(r#"{{printf "%s=%d %05.2f %q %t" .s .n .f .s .ok}}"#, &doc),
        "hi=3 01.50 \"hi\" true"
    );
    assert_eq!(render(r#"{{index .obj "k"}}"#, &doc), "v");
    assert_eq!(render(r#"{{index .arr 1}}"#, &doc), "b");
    assert_eq!(
        render(r#"{{len .arr}}/{{len .obj}}/{{len .s}}"#, &doc),
        "3/2/2"
    );
    assert_eq!(
        render(
            r#"{{eq .n 3}} {{ne .n 4}} {{lt 1 2}} {{le 2 2}} {{gt 3 2}} {{ge 2 3}}"#,
            &doc
        ),
        "true true true true true false"
    );
    assert_eq!(
        render(r#"{{eq .n 4 3 3}}/{{eq .n 1 2}}"#, &doc),
        "true/false"
    );
    assert_eq!(render(r#"{{and 1 2 3}}/{{and 0 2}}"#, &doc), "3/0");
    assert_eq!(render(r#"{{or 0 "" "x"}}/{{or 0 ""}}"#, &doc), "x/");
    assert_eq!(render(r#"{{not 0}}/{{not "x"}}"#, &doc), "true/false");
    assert_eq!(render(r#"{{range slice .arr 1}}{{.}}{{end}}"#, &doc), "bc");
    assert_eq!(render(r#"{{slice .arr 1 2 | len}}"#, &doc), "1");
    assert_eq!(render(r#"{{call printf "%s!" .s}}"#, &doc), "hi!");
    assert_eq!(render(r#"{{print "a" 1 2 "b"}}"#, &doc), "a1 2b");
    assert_eq!(render(r#"{{println "a" 1}}"#, &doc), "a 1\n");
    assert_eq!(
        render(r#"{{printf "%x-%X-%o-%b" 255 255 8 5}}"#, &doc),
        "ff-FF-10-101"
    );
    assert_eq!(
        render(r#"{{printf "%-5s|%5d" .s .n}}"#, &doc),
        "hi   |    3"
    );
    assert_eq!(
        render(r#"{{html "<a&'\"b>"}}"#, &doc),
        "&lt;a&amp;&#39;&#34;b&gt;"
    );
    assert_eq!(render(r#"{{urlquery "a b/c"}}"#, &doc), "a+b%2Fc");
    assert_eq!(render(r#"{{js "a'b<c>"}}"#, &doc), "a\\'b\\u003Cc\\u003E");
    assert_eq!(render(r#"{{.b64 | base64decode}}"#, &doc), "hello");
    assert_eq!(render(r#"{{.enc | base64decode}}"#, &doc), "pq");
    assert_eq!(render(r#"{{json .obj}}"#, &doc), r#"{"k":"v","k2":"v2"}"#);
    assert_eq!(
        render(r#"{{printf "%v %v %T %T" .arr .obj .n .s}}"#, &doc),
        "[a b c] map[k:v k2:v2] int string"
    );
}

#[test]
fn missing_keys_allow_and_disallow() {
    let doc = parse_doc(r#"{"metadata":{"name":"pod-a","annotations":{"a":"b"}},"arr":[1]}"#);
    assert_eq!(render(r#"{{.metadata.missing}}"#, &doc), "<no value>");
    assert_eq!(render(r#"{{.metadata.missing.deep}}"#, &doc), "<no value>");
    assert_eq!(
        render(r#"{{if .metadata.missing}}yes{{else}}no{{end}}"#, &doc),
        "no"
    );
    assert_eq!(
        render(r#"{{range .metadata.missing}}x{{else}}empty{{end}}"#, &doc),
        "empty"
    );
    assert_eq!(
        render(r#"{{with .metadata.missing}}x{{else}}no{{end}}"#, &doc),
        "no"
    );

    let strict = EvalOptions {
        allow_missing_keys: false,
        ..EvalOptions::default()
    };
    let err = render_with(r#"{{.metadata.missing}}"#, &doc, strict).expect_err("missing key");
    assert_eq!(err.kind(), TemplateErrorKind::MissingKey);
    let err = render_with(r#"{{index .metadata.annotations "nope"}}"#, &doc, strict)
        .expect_err("missing indexed key");
    assert_eq!(err.kind(), TemplateErrorKind::MissingKey);
    assert_eq!(
        render_with(r#"{{.metadata.name}}"#, &doc, strict).expect("existing key"),
        "pod-a"
    );
}

#[test]
fn parse_and_runtime_error_kinds() {
    assert_eq!(
        GoTemplate::parse("{{").expect_err("unterminated").kind(),
        TemplateErrorKind::UnterminatedAction
    );
    assert_eq!(
        GoTemplate::parse(r#"{{"abc}}"#).expect_err("string").kind(),
        TemplateErrorKind::UnterminatedString
    );
    assert_eq!(render(r#"{{"a\nb"}}"#, &parse_doc("{}")), "a\nb");
    assert_eq!(
        GoTemplate::parse("{{nope .}}")
            .expect_err("unknown fn")
            .kind(),
        TemplateErrorKind::UnknownFunction
    );
    assert_eq!(
        GoTemplate::parse("{{break}}").expect_err("break").kind(),
        TemplateErrorKind::Syntax
    );
    assert_eq!(
        GoTemplate::parse("{{if .x}}").expect_err("end").kind(),
        TemplateErrorKind::Syntax
    );
    let doc = parse_doc(r#"{"b64":"!!!"}"#);
    let err = render_with("{{.b64 | base64decode}}", &doc, EvalOptions::default())
        .expect_err("bad base64");
    assert_eq!(err.kind(), TemplateErrorKind::Execution);
}

#[test]
fn depth_step_and_output_limits() {
    let doc = parse_doc(r#"{"items":[1,2,3,4,5],"text":"hello"}"#);

    let recursive = r#"{{define "r"}}{{template "r"}}{{end}}{{template "r"}}"#;
    let depth_opts = EvalOptions {
        max_depth: 8,
        ..EvalOptions::default()
    };
    let err = render_with(recursive, &doc, depth_opts).expect_err("depth limit");
    assert_eq!(err.kind(), TemplateErrorKind::DepthExceeded);

    let step_opts = EvalOptions {
        max_steps: 3,
        ..EvalOptions::default()
    };
    let err =
        render_with(r#"{{range .items}}{{.}}{{end}}"#, &doc, step_opts).expect_err("step limit");
    assert_eq!(err.kind(), TemplateErrorKind::StepLimit);

    let out_opts = EvalOptions {
        max_output_bytes: 4,
        ..EvalOptions::default()
    };
    assert_eq!(
        render_with("{{.text}}", &doc, out_opts)
            .expect_err("output limit")
            .kind(),
        TemplateErrorKind::OutputLimit
    );
    let out_opts = EvalOptions {
        max_output_bytes: 5,
        ..EvalOptions::default()
    };
    assert_eq!(
        render_with("{{.text}}", &doc, out_opts).expect("fits"),
        "hello"
    );
    let out_opts = EvalOptions {
        max_output_bytes: 10,
        max_steps: 1,
        ..EvalOptions::default()
    };
    assert_eq!(
        render_with("x{{.text}}", &doc, out_opts)
            .expect_err("step")
            .kind(),
        TemplateErrorKind::StepLimit
    );
}

#[test]
fn upstream_go_template_escapers_lexer_and_printf_parity() {
    let doc = parse_doc(r#"{}"#);
    // UTF-8 preservation + U+2028/U+2029 escaping in js; NUL replacement in html.
    assert_eq!(
        render(r#"{{js "café\u2028\u2029\x00\n\t<>&'\"=\\"}}"#, &doc),
        r#"café\u2028\u2029\u0000\u000A\u0009\u003C\u003E\u0026\'\"\u003D\\"#
    );
    assert_eq!(render(r#"{{html "a\x00b"}}"#, &doc), "a\u{FFFD}b");

    // Lexer unary +, leading-zero octal, and raw byte UTF-8 escapes (\xHH, \NNN).
    assert_eq!(
        render(
            r#"{{+1}}|{{+3.5}}|{{010}}|{{"\xc3\xa9"}}|{{"\303\251"}}"#,
            &doc
        ),
        "1|3.5|8|é|é"
    );

    // printf parity against upstream Go fmt.Sprintf (kubectl v1.37.1).
    assert_eq!(
        render(
            r#"{{printf "%#v|%#x|%+#x|%#06x|%#06x|%#6x|% 05d|%.4d|%.0d|%06.3d|%#o|%#o|%#06o|%#x" "hi" -10 10 10 -10 10 7 -7 0 7 -8 0 8 0}}"#,
            &doc
        ),
        r#""hi"|-0xa|+0xa|0x00000a|-0x0000a|   0xa| 0007|-0007||   007|-010|0|000010|0x0"#
    );
    assert_eq!(
        render(
            r#"{{printf "%.3g|%g|%G|%g|%g|%g|%g|%.3g|%.0g" 12.345 1000000.0 1000000.0 0.0001 0.00001 123456.0 1234567.0 0.001234 12.34}}"#,
            &doc
        ),
        "12.3|1e+06|1E+06|0.0001|1e-05|123456|1.234567e+06|0.00123|1e+01"
    );
    // Multi-byte UTF-8 invalid verb does not split UTF-8 code points.
    assert_eq!(render(r#"{{printf "%é!" 1}}"#, &doc), "%!é(int=1)!");
}
