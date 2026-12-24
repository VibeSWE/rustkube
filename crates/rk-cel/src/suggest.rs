//! "Did you mean" suggestions of cel-go's checker (v0.33,
//! `common/env/catalog.go`), as the Kubernetes v1.38 environment fills the
//! catalog: the functions, macros and standard types of its default
//! compatibility version (1.37), plus the variables of the [`CompileEnv`].
//!
//! Cold path: only the undeclared references of
//! [`crate::check_diagnostics`] are looked up.

use crate::typecheck::CompileEnv;

/// cel-go `maxEditDistanceIterations`.
const MAX_EDIT_DISTANCE_ITERATIONS: usize = 64 * 64;

/// The catalog without the variables.
const SYMBOLS: &[&str] = &[
    // Operators (`common/operators`).
    "_?_:_",
    "_&&_",
    "_||_",
    "!_",
    "@not_strictly_false",
    "__not_strictly_false__",
    "_==_",
    "_!=_",
    "_+_",
    "_/_",
    "_%_",
    "_*_",
    "-_",
    "_-_",
    "_<_",
    "_<=_",
    "_>_",
    "_>=_",
    "_[_]",
    "_[?_]",
    "_?._",
    "@in",
    "_in_",
    "in",
    // Standard functions and types (`common/stdlib`).
    "size",
    "type",
    "bool",
    "bytes",
    "double",
    "duration",
    "dyn",
    "int",
    "string",
    "timestamp",
    "uint",
    "contains",
    "endsWith",
    "startsWith",
    "matches",
    "getFullYear",
    "getMonth",
    "getDayOfYear",
    "getDayOfMonth",
    "getDate",
    "getDayOfWeek",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
    "list",
    "map",
    "null_type",
    "google.protobuf.Duration",
    "google.protobuf.Timestamp",
    // Standard and two-variable macros.
    "has",
    "all",
    "exists",
    "exists_one",
    "existsOne",
    "filter",
    "transformList",
    "transformMap",
    "transformMapEntry",
    "cel.@mapInsert",
    // `cel.OptionalTypes` version 2.
    "optional.of",
    "optional.ofNonZeroValue",
    "optional.none",
    "optional.unwrap",
    "unwrapOpt",
    "value",
    "hasValue",
    "or",
    "orValue",
    "optMap",
    "optFlatMap",
    "first",
    "last",
    // `ext.Strings` version 2.
    "charAt",
    "indexOf",
    "lastIndexOf",
    "lowerAscii",
    "upperAscii",
    "replace",
    "split",
    "substring",
    "trim",
    "format",
    "strings.quote",
    "join",
    // `ext.Sets` and `ext.Lists` version 3.
    "sets.contains",
    "sets.equivalent",
    "sets.intersects",
    "slice",
    "flatten",
    "sort",
    "sortBy",
    "@sortByAssociatedKeys",
    "lists.range",
    "reverse",
    "distinct",
    // `k8s.io/apiserver/pkg/cel/library`: lists, regex, urls.
    "isSorted",
    "sum",
    "max",
    "min",
    "includes",
    "find",
    "findAll",
    "url",
    "isURL",
    "getScheme",
    "getHost",
    "getHostname",
    "getPort",
    "getEscapedPath",
    "getQuery",
    // authz, authz selectors.
    "path",
    "group",
    "serviceAccount",
    "resource",
    "subresource",
    "namespace",
    "name",
    "check",
    "errored",
    "error",
    "allowed",
    "reason",
    "fieldSelector",
    "labelSelector",
    // quantity, semver.
    "quantity",
    "isQuantity",
    "sign",
    "isGreaterThan",
    "isLessThan",
    "compareTo",
    "asApproximateFloat",
    "asInteger",
    "isInteger",
    "add",
    "sub",
    "semver",
    "isSemver",
    "major",
    "minor",
    "patch",
    // ip, cidr (version 0: no `isMask`).
    "ip",
    "isIP",
    "ip.isCanonical",
    "family",
    "isUnspecified",
    "isLoopback",
    "isLinkLocalMulticast",
    "isLinkLocalUnicast",
    "isGlobalUnicast",
    "cidr",
    "isCIDR",
    "containsIP",
    "containsCIDR",
    "prefixLength",
    "masked",
    // format.
    "validate",
    "format.named",
    "format.dns1123Label",
    "format.dns1123Subdomain",
    "format.dns1035Label",
    "format.qualifiedName",
    "format.dns1123LabelPrefix",
    "format.dns1123SubdomainPrefix",
    "format.dns1035LabelPrefix",
    "format.labelValue",
    "format.uri",
    "format.uuid",
    "format.byte",
    "format.date",
    "format.datetime",
];

/// The suffix cel-go's `formatSuggestionSuffix` adds to an error about
/// `name`: empty for a catalog symbol used in the wrong place, `None` when
/// nothing in the catalog resembles `name`.
pub(crate) fn suggestion_suffix(name: &str, env: &CompileEnv) -> Option<String> {
    let vars = env.vars.keys().map(String::as_str);
    let found = find(name, SYMBOLS.iter().copied().chain(vars));
    match found.as_slice() {
        [] => None,
        [one] if *one == name => Some(String::new()),
        [one] => Some(format!(" (did you mean '{one}'?)")),
        [one, two, ..] => Some(format!(" (did you mean '{one}' or '{two}'?)")),
    }
}

/// cel-go `Catalog.Find`: `name` itself, else the (at most two) closest
/// symbols by edit distance, else the shortest two it is a prefix of. A
/// dotted name only resembles dotted symbols, a simple name simple ones.
fn find<'a>(name: &str, symbols: impl Iterator<Item = &'a str> + Clone) -> Vec<&'a str> {
    if let Some(exact) = symbols.clone().find(|s| *s == name) {
        return vec![exact];
    }
    let dotted = name.contains('.');
    let alike = symbols.filter(|s| s.contains('.') == dotted);
    let max_dist = match name.len() {
        0 => return Vec::new(),
        1..=3 => 1,
        4..=8 => 2,
        n => n / 3,
    };
    let mut best = usize::MAX;
    let mut out: Vec<&str> = Vec::new();
    for sym in alike.clone() {
        let dist = edit_distance(name, sym);
        if dist > max_dist || dist > best {
            continue;
        }
        if dist < best {
            best = dist;
            out.clear();
        }
        out.push(sym);
    }
    if out.is_empty() && name.len() >= 2 {
        out.extend(alike.filter(|s| s.starts_with(name)));
    }
    out.sort_unstable_by_key(|s| (s.len(), *s));
    out.dedup();
    out.truncate(2);
    out
}

/// cel-go `EditDistance`: Damerau-Levenshtein over code points, abandoned
/// (`usize::MAX`) once every alignment is further off than a third of the
/// longer string.
fn edit_distance(a: &str, b: &str) -> usize {
    let (ra, rb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (la, lb) = (ra.len(), rb.len());
    if la == 0 || lb == 0 {
        return la.max(lb);
    }
    if (la >= 16 && la * 2 >= lb * 3) || (lb >= 16 && lb * 2 >= la * 3) {
        return la.abs_diff(lb);
    }
    if la * lb > MAX_EDIT_DISTANCE_ITERATIONS {
        return usize::MAX;
    }
    let threshold = la.max(lb) / 3;
    let at = |row: &[usize], j: usize| row.get(j).copied().unwrap_or(usize::MAX - 1);
    // Rows `i - 2`, `i - 1` and `i` of the distance matrix.
    let mut before: Vec<usize> = Vec::new();
    let mut above: Vec<usize> = (0..=lb).collect();
    let mut row: Vec<usize> = Vec::with_capacity(lb + 1);
    let mut last_a = None;
    for (i, &ca) in ra.iter().enumerate() {
        row.clear();
        row.push(i + 1);
        let (mut left, mut row_min, mut last_b) = (i + 1, i + 1, None);
        for (j, &cb) in rb.iter().enumerate() {
            let mut d = (at(&above, j + 1) + 1)
                .min(left + 1)
                .min(at(&above, j) + usize::from(ca != cb));
            if last_b == Some(ca) && last_a == Some(cb) {
                d = d.min(at(&before, j - 1) + 1);
            }
            row.push(d);
            row_min = row_min.min(d);
            left = d;
            last_b = Some(cb);
        }
        if row_min > threshold {
            return usize::MAX;
        }
        core::mem::swap(&mut before, &mut above);
        core::mem::swap(&mut above, &mut row);
        last_a = Some(ca);
    }
    at(&above, lb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::CelType;

    #[test]
    fn symbols_are_listed_once() {
        let mut names = SYMBOLS.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SYMBOLS.len());
    }

    #[test]
    fn edit_distance_is_that_of_cel_go() {
        for (a, b, want) in [
            ("", "", 0),
            ("", "abc", 3),
            ("abc", "", 3),
            ("size", "size", 0),
            ("object", "objct", 1),
            ("object", "obejct", 1),
            ("contains", "contians", 1),
            ("request", "requests", 1),
            // Abandoned: every alignment is past a third of the length.
            ("test", "last", usize::MAX),
            ("abc", "xyz", usize::MAX),
            // Lengths too far apart to be compared character by character.
            ("isLinkLocalMulticast", "is", 18),
            ("is", "isLinkLocalMulticast", 18),
        ] {
            assert_eq!(edit_distance(a, b), want, "{a} / {b}");
        }
    }

    #[test]
    fn finds_what_the_catalog_would() {
        let env = CompileEnv::new(CelType::Dyn)
            .without_self()
            .with_var("object", CelType::Dyn)
            .with_var("oldObject", CelType::Dyn)
            .with_var("request", CelType::Dyn);
        for (name, want) in [
            // The names of upstream's own tests: nothing alike.
            ("noSuchVar", None),
            ("foo", None),
            ("test", None),
            ("params", None),
            ("asdausidyhASDNJm", None),
            ("", None),
            // A variable, a function, a macro.
            ("objct", Some(" (did you mean 'object'?)")),
            ("requets", Some(" (did you mean 'request'?)")),
            ("lowerAsci", Some(" (did you mean 'lowerAscii'?)")),
            ("exist", Some(" (did you mean 'exists'?)")),
            // Two at the same distance, shorter first, then by name.
            ("mix", Some(" (did you mean 'max' or 'min'?)")),
            // A prefix, when nothing is within the edit distance.
            ("transform", Some(" (did you mean 'transformMap'?)")),
            (
                "transf",
                Some(" (did you mean 'transformMap' or 'transformList'?)"),
            ),
            // Dotted names resemble dotted names only.
            ("sets.contain", Some(" (did you mean 'sets.contains'?)")),
            ("objct.spec", None),
            ("optional", None),
            // A known name in the wrong place needs no hint.
            ("size", Some("")),
            ("optional.none", Some("")),
        ] {
            assert_eq!(suggestion_suffix(name, &env).as_deref(), want, "{name}");
        }
    }
}
