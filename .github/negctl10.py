"""Revert one r10 fix while keeping every test (DO-NOT-LAND negative control).

usage: negctl10.py <root> oid|hightag|discovery|output|diag
"""
import sys
root, variant = sys.argv[1], sys.argv[2]
def edit(path, old, new):
    p = f'{root}/{path}'
    s = open(p).read()
    assert s.count(old) == 1, (path, old[:80])
    open(p, 'w').write(s.replace(old, new))
TC = 'crates/rk-controller-manager/src/vaptypecheck.rs'
VS = 'crates/rk-controller-manager/src/vapstatus.rs'
if variant == 'oid':
    # FB-01-I: attribute types read as any OBJECT IDENTIFIER contents (r9).
    edit('crates/rk-authn/src/csr.rs',
         '            der::validate_der_oid(oid, "CSR subject attribute type")?;\n', '')
elif variant == 'hightag':
    # FB-01-I: a high-tag-number value identifier carried raw (r9).
    edit('crates/rk-authn/src/der.rs', '''    if tag & 0x1F == 0x1F {
        return Err(invalid_request_value("high-tag-number identifier"));''', '''    if tag & 0x1F == 0x1F && false {
        return Err(invalid_request_value("high-tag-number identifier"));''')
elif variant == 'discovery':
    # FB-03-E: kind lookups uncharged (r9).
    edit(TC, '                    charge(budget, DISCOVERY_ATTEMPT_UNITS)?;\n', '')
elif variant == 'output':
    # FB-03-F: warnings rendered without an allowance, no size guard (r9).
    edit(TC, '    let mut out_left = output_bytes.saturating_sub(OUTPUT_RESERVE_BYTES);\n',
         '    let _ = output_bytes;\n    let mut out_left = usize::MAX;\n')
    edit(VS, '    if encoded_len(&candidate) > STATUS_LIMIT {\n        // Not expected',
         '    if false {\n        // Not expected')
elif variant == 'diag':
    # FB-03-F (rk-cel): bounded rendering ignores its bound.
    edit('crates/rk-cel/src/diag.rs', '            if out.len() > max_bytes {\n                return None;\n            }\n', '')
    edit('crates/rk-cel/src/diag.rs', '        (out.len() <= max_bytes).then_some(out)\n', '        let _ = max_bytes;\n        Some(out)\n')
else:
    sys.exit(f'unknown variant {variant}')
