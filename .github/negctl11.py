"""Revert one r11 fix while keeping every test (DO-NOT-LAND negative control).

usage: negctl11.py <root> exact|fallback
"""
import sys
root, variant = sys.argv[1], sys.argv[2]
def edit(path, old, new):
    p = f'{root}/{path}'
    s = open(p).read()
    assert s.count(old) == 1, (path, old[:80])
    open(p, 'w').write(s.replace(old, new))
VS = 'crates/rk-controller-manager/src/vapstatus.rs'
if variant == 'exact':
    # FB-03-F: r10's conservative write decision (no candidate above the
    # rendering limit is written).
    edit(VS, '''            if advanced != policy.status {
                out.push(advanced);
            }
            out''', '''            if advanced != policy.status {
                out.push(advanced);
            }
            out.retain(|st| {
                let mut c = policy.clone();
                c.status = st.clone();
                encoded_len(&c) <= RENDER_LIMIT
            });
            out''')
elif variant == 'fallback':
    # FB-03-F: a size rejection retried like any other error.
    edit(VS, 'Err(e) if is_too_large(&e) => {}', 'Err(e) if is_too_large(&e) && false => {}')
else:
    sys.exit(f'unknown variant {variant}')
