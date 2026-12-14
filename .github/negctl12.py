"""Revert one r12 fix while keeping every test (DO-NOT-LAND negative control).

usage: negctl12.py <root> report|identity|byname|base|inline
"""
import sys
root, variant = sys.argv[1], sys.argv[2]
def edit(path, old, new):
    p = f'{root}/{path}'
    s = open(p).read()
    assert s.count(old) == 1, (path, old[:80])
    open(p, 'w').write(s.replace(old, new))
VS = 'crates/rk-controller-manager/src/vapstatus.rs'
NAME = '        ev.metadata.name = too_large_event_name(&meta.name, &meta.uid, meta.generation);\n'
if variant == 'report':
    # FB-03-H: report whenever every candidate was refused (r11).
    edit(VS, '        if policy.metadata.generation > policy.status.observed_generation {\n            self.report_too_large(policy).await?;',
         '        if true {\n            self.report_too_large(policy).await?;')
elif variant == 'identity':
    # FB-03-I: a fresh time-based Event name per attempt (r11's recorder names).
    edit(VS, NAME, '''        ev.metadata.name = crate::util::generate_event_name(
            &meta.name,
            i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos(),
            )
            .unwrap_or_default(),
        );
''')
elif variant == 'byname':
    # FB-03-I: identity by name and generation only (r11's map key).
    edit(VS, NAME, '        ev.metadata.name = too_large_event_name(&meta.name, "", meta.generation);\n')
elif variant == 'base':
    # FB-03-H and FB-03-I together: the unfixed r11 controller (a3d726108) under the r12 tests.
    import subprocess
    subprocess.run(['git', '-C', root, 'checkout', 'a3d726108275c818126ced519d0539b720096359', '--', VS], check=True)
elif variant == 'inline':
    # FB-03-J: the Event delivered inside the reconcile again (holds the worker).
    edit(VS, '''        let _detached = tokio::spawn(async move {
            let _slot = slot;
            deliver_event(&sink, &request, &Kube::new(ev), retry).await
        });''', '''        let _detached = tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(async move {
            let _slot = slot;
            deliver_event(&sink, &request, &Kube::new(ev), retry).await
        }));''')
else:
    sys.exit(f'unknown variant {variant}')
