from pathlib import Path
import re,collections,json,sys,csv
metrics=collections.defaultdict(lambda:collections.defaultdict(list))
for p in Path('crates').rglob('*.rs'):
 if p.parts[2] not in ['src','tests']: continue
 s=p.read_text()
 keys=re.findall(r'const\s+(\w+_BUDGET)\s*:\s*usize\s*=\s*usize::MAX\s*;',s)
 if not keys: continue
 pkg=p.parts[1]
 target='--lib' if p.parts[2]=='src' else '--test '+p.parts[3].split('.')[0]
 if target=='--test probes': target='--test '+{'rk-api-core':'defaulting','rk-api-meta':'proptest_meta'}[pkg]
 for k in keys:
  m=re.search(r'assert!\(\s*(\w+)\s*<=\s*'+k+r'\b',s)
  if not m: print("NOASSERT",k,file=sys.stderr);continue
  fn=re.findall(r'(?:^|\n)\s*(?:pub\s+)?(?:async )?fn (\w+)\(',s[:m.start()])[-1]
  t=re.findall(r'#\[(?:tokio::)?test(?:\([^\]]*\))?\]',s[:m.start()])
  if t:
   tmp=s[:m.start()].rsplit(t[-1],1)[1]
   fns=re.findall(r'(?:async )?fn (\w+)\(',tmp)
   if fns and fns[0]!=fn: print("nested",pkg,fn,fns[0],file=sys.stderr);fn=fns[0]
  metrics[pkg][target].append([str(p),fn,k,m[1]])
import subprocess as sp, os
groups=[
'rk-informer rk-controller-manager rk-controller-runtime rk-apf rk-workqueue rk-scheduler rk-scheduler-core',
'rk-kubelet rk-kubelet-streaming rk-volume-manager rk-volume-binding rk-projected rustkube-kubelet-rt',
'rk-mvcc-cacher rk-meta-soa rk-dns-wire rk-metrics rk-authz-eval rk-proxy-nft rk-proxy rk-etcd-shim',
'rk-api-core rk-api-meta rk-dyndoc rk-schema rk-cel rk-ssa rk-authz rk-authn rk-admission rk-crd',
'rk-crypto-kms rk-metrics-api rk-client-remote rustkube-rt rustkube-oci rk-apiserver',
'rustkube-server-single','rk-apf','rk-informer','rk-controller-manager']
packages=groups[int(sys.argv[1])].split()
failed=[]
for pkg in packages:
 if not metrics[pkg]:
  failed.append(pkg+':missing');continue
 for target,probes in metrics[pkg].items():
  for file,fn,k,var in probes:
   p=Path(file)
   s=p.read_text()
   m=re.search(r'assert!\(\s*(\w+)\s*<=\s*'+k+r'\b',s)
   p.write_text(s[:m.start()]+'eprintln!("R2 '+k+' {}", '+var+');\n'+s[m.start():])
for pkg in packages:
 for target,probes in metrics[pkg].items():
  cmd=['cargo','test','--locked','-p',pkg,*target.split(),'--no-run','--message-format=json-render-diagnostics']
  print('Building',pkg,target,flush=True)
  r=sp.run(cmd,stdout=sp.PIPE,text=True)
  if r.returncode:
   failed.append(pkg+':build');continue
  files=[json.loads(line) for line in r.stdout.splitlines()]
  exes=[x['executable'] for x in files if x.get('executable') and x['profile']['test']]
  if len(exes)!=1:
   print('bad executable count',exes);failed.append(pkg+':binary');continue
  for i in range(3):
   res=sp.run([exes[0],'--test-threads=1','--nocapture',*sorted(set(x[1] for x in probes))],capture_output=True,text=True,timeout=210)
   out=res.stderr+'\n'+res.stdout
   vals=re.findall(r'R2 (\w+)_BUDGET (\d+)',out)
   for key,v in vals:
    print('MEASURE',pkg,i,key,v,flush=True)
   missing={x[2] for x in probes}-{key+'_BUDGET' for key,v in vals}
   if missing or res.returncode:
    print('Missing or failed',pkg,missing, res.returncode, out[-2000:],flush=True)
    failed.append(pkg+':run');break
print('FINISHED',packages,failed,flush=True)
sys.exit(bool(failed))
