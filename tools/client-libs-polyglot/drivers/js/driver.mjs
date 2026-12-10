// test-client-libs-polyglot driver: official JavaScript client (@kubernetes/client-node).
//
// Runs the shared step list (run_polyglot.REQUIRED_STEPS) against --kubeconfig and
// writes an rk-client-libs-polyglot-result/v1 JSON file to --result-out.
// Exit 0 when no step failed, 1 when a step failed, 2 when the driver could not run.
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import * as k8s from '@kubernetes/client-node';
import { validateServerRelativeUrl } from './url_guard.mjs';

const SCHEMA = 'rk-client-libs-polyglot-result/v1';
const LANG = 'js';
const MANAGER = `rk-polyglot-${LANG}`;
const RUN_LABEL = 'polyglot.rustkube.dev/run-id';
// Per-run secret from the orchestrator (env, never argv): proves at cleanup that this run created the namespace.
const NONCE_LABEL = 'polyglot.rustkube.dev/run-nonce';
const NONCE_ENV = 'RKPG_NAMESPACE_NONCE';
const RBAC_SA = 'rkpg-noperm';
const NS_PREFIX = 'rkpg-';
const MERGE = 'application/merge-patch+json';
const STRATEGIC = 'application/strategic-merge-patch+json';
const APPLY = 'application/apply-patch+yaml';
const PENDING_CODES = new Set([405, 406, 415, 501]);
const ENDPOINT_404_STEPS = new Set(['openapi_v3', 'pod_logs', 'pod_exec', 'rbac_forbidden']);
const MAX_LIST_PAGES = 10;

class StepFailed extends Error {}
class Skipped extends Error {}
const check = (cond, msg) => { if (!cond) throw new StepFailed(msg); };
const now = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function parseArgs(argv) {
  const a = { restrictedKubeconfig: '', skipPodIo: false, podTimeout: 180 };
  const keys = { '--kubeconfig': 'kubeconfig', '--restricted-kubeconfig': 'restrictedKubeconfig', '--namespace': 'namespace',
    '--run-id': 'runId', '--result-out': 'resultOut', '--pod-image': 'podImage', '--expect-client-version': 'expect',
    '--pod-timeout': 'podTimeout' };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--skip-pod-io') { a.skipPodIo = true; continue; }
    const k = keys[argv[i]];
    if (!k || i + 1 >= argv.length) throw new Error(`bad argument ${argv[i]}`);
    a[k] = argv[++i];
  }
  for (const k of ['kubeconfig', 'namespace', 'runId', 'resultOut', 'podImage']) if (!a[k]) throw new Error(`missing --${k}`);
  a.podTimeout = Number(a.podTimeout);
  return a;
}

function clientVersion() {
  const entry = fileURLToPath(import.meta.resolve('@kubernetes/client-node'));
  let dir = path.dirname(entry);
  for (let i = 0; i < 4; i++) {
    const p = path.join(dir, 'package.json');
    if (fs.existsSync(p)) {
      const pkg = JSON.parse(fs.readFileSync(p, 'utf8'));
      if (pkg.name === '@kubernetes/client-node') return pkg.version;
    }
    dir = path.dirname(dir);
  }
  return null;
}

function parseErrorBody(e) {
  const code = typeof e?.code === 'number' ? e.code : null;
  let body = e?.body;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch { body = null; } }
  return [code, body && typeof body === 'object' ? body : null];
}

function httpError(e) {
  const [code, body] = parseErrorBody(e);
  return [code, body ? body.reason ?? null : null];
}

async function main() {
  const a = parseArgs(process.argv.slice(2));
  const result = { schema: SCHEMA, lang: LANG, client_library: '@kubernetes/client-node', client_version: clientVersion(),
    runtime: `node ${process.versions.node}`, namespace: a.namespace, run_id: a.runId, started_at: now(), steps: [] };
  const kc = new k8s.KubeConfig();
  kc.loadFromFile(a.kubeconfig);
  const core = kc.makeApiClient(k8s.CoreV1Api);
  const ns = a.namespace;
  const expectedRbacUser = `system:serviceaccount:${NS_PREFIX}rbac-${a.runId}:${RBAC_SA}`;
  const logMarker = `rk-polyglot-log-${LANG}-${a.runId}`;
  const execMarker = `rk-polyglot-exec-${LANG}-${a.runId}`;
  const nsState = { created: false, uid: null, reason: '' };
  const requireOwnedNamespace = () => {
    if (!nsState.created || !nsState.uid) {
      throw new StepFailed(`aborted: namespace_create did not create namespace ${ns} (${nsState.reason || 'not created'})`);
    }
    return nsState.uid;
  };
  const meta = (name, labels = {}) => ({ name, labels: { [RUN_LABEL]: a.runId, ...labels } });
  const patch = (name, body, contentType, extra = {}) =>
    core.patchNamespacedConfigMap({ name, namespace: ns, body, ...extra }, k8s.setHeaderOptions('Content-Type', contentType));

  async function rawGet(p) {
    let url;
    try {
      url = validateServerRelativeUrl(kc.getCurrentCluster().server, p);
    } catch (e) {
      throw new StepFailed(e.message);
    }
    const opts = { method: 'GET', headers: { Accept: 'application/json' } };
    await kc.applyToHTTPSOptions(opts);
    return new Promise((resolve, reject) => {
      const req = https.request(url, opts, (res) => {
        let data = '';
        res.on('data', (d) => { data += d; });
        res.on('end', () => {
          if (res.statusCode >= 400) {
            let body = null; try { body = JSON.parse(data); } catch { /* text */ }
            reject(Object.assign(new Error(`GET ${p}: HTTP ${res.statusCode}`), { code: res.statusCode, body }));
          } else {
            try { resolve(JSON.parse(data)); } catch (e) { reject(e); }
          }
        });
      });
      req.on('error', reject);
      req.setTimeout(60000, () => req.destroy(new Error('timeout')));
      req.end();
    });
  }

  function watchFor(rv, sel, name) {
    // Resolves with the first event for `name` after `rv`, then aborts the watch.
    return new Promise((resolve, reject) => {
      let done = false;
      let ctrl = null;
      const finish = (fn, v) => { if (!done) { done = true; if (ctrl) ctrl.abort(); fn(v); } };
      const timer = setTimeout(() => finish(reject, new StepFailed(`no watch event for ${name} from rv ${rv}`)), 25000);
      new k8s.Watch(kc).watch(`/api/v1/namespaces/${ns}/configmaps`, { labelSelector: sel, resourceVersion: rv, timeoutSeconds: 20 },
        (type, obj) => { if (obj?.metadata?.name === name) { clearTimeout(timer); finish(resolve, { type, obj }); } },
        (err) => { clearTimeout(timer); finish(reject, err || new StepFailed(`watch from rv ${rv} ended without an event for ${name}`)); })
        .then((c) => { ctrl = c; if (done) c.abort(); }, (err) => { clearTimeout(timer); finish(reject, err); });
    });
  }

  const steps = [
    ['version', async () => {
      const v = await kc.makeApiClient(k8s.VersionApi).getCode();
      return { gitCommit: v.gitCommit, compiler: v.compiler, gitVersion: v.gitVersion };
    }],
    ['discovery', async () => {
      const coreV = await kc.makeApiClient(k8s.CoreApi).getAPIVersions();
      const groups = await kc.makeApiClient(k8s.ApisApi).getAPIVersions();
      const res = await core.getAPIResources();
      const apps = await kc.makeApiClient(k8s.AppsV1Api).getAPIResources();
      const ev = { has_core_v1: (coreV.versions || []).includes('v1'), has_apps: (groups.groups || []).some((g) => g.name === 'apps'),
        has_configmaps: (res.resources || []).some((r) => r.name === 'configmaps'),
        has_deployments: (apps.resources || []).some((r) => r.name === 'deployments'), group_count: (groups.groups || []).length };
      check(ev.has_core_v1 && ev.has_apps && ev.has_configmaps, `discovery incomplete: ${JSON.stringify(ev)}`);
      return ev;
    }],
    ['openapi_v3', async () => {
      const index = await rawGet('/openapi/v3');
      const rel = index?.paths?.['api/v1']?.serverRelativeURL;
      check(!!rel, 'openapi/v3 index has no api/v1 entry');
      const doc = await rawGet(rel);
      const schema = doc?.components?.schemas?.['io.k8s.api.core.v1.ConfigMap'];
      const ok = !!(schema && schema.properties && 'data' in schema.properties);
      check(ok, 'ConfigMap schema missing from /openapi/v3/api/v1');
      return { paths: Object.keys(index.paths || {}).length, configmap_schema: ok };
    }],
    ['namespace_create', async () => {
      const nonce = process.env[NONCE_ENV] || '';
      check(nonce.length > 0, `${NONCE_ENV} is not set: refusing to create a namespace the orchestrator could not prove this run owns`);
      const resp = await core.createNamespaceWithHttpInfo({ body: { metadata: meta(ns, { 'polyglot.rustkube.dev/lang': LANG, [NONCE_LABEL]: nonce }) } });
      const status = resp?.httpStatusCode;
      const created = resp?.data;
      const uid = created?.metadata?.uid;
      const labels = created?.metadata?.labels || {};
      // Positive creation evidence BEFORE any namespaced write: only 201 Created proves THIS POST created it (a 200
      // may hand back an existing namespace), and the returned object must carry OUR run's nonce label.
      check(status === 201, `namespace create answered HTTP ${status}, not 201 Created: refusing to adopt ${ns}`);
      check(created?.metadata?.name === ns && typeof uid === 'string' && uid.trim().length > 0, 'namespace create returned no uid');
      check(labels[NONCE_LABEL] === nonce && labels[RUN_LABEL] === a.runId,
        `namespace ${ns} returned by create does not carry this run's nonce label: refusing to adopt it`);
      nsState.created = true;
      nsState.uid = uid;
      return { namespace: created.metadata.name, uid, http_status: status, nonce_label_verified: true };
    }],
    ['configmap_crud', async () => {
      requireOwnedNamespace();
      const created = await core.createNamespacedConfigMap({ namespace: ns,
        body: { metadata: meta('crud', { 'polyglot.rustkube.dev/crud': '1' }), data: { a: '1' } } });
      const got = await core.readNamespacedConfigMap({ name: 'crud', namespace: ns });
      check(JSON.stringify(got.data) === '{"a":"1"}', `read back data ${JSON.stringify(got.data)}`);
      got.data = { a: '2' };
      const updated = await core.replaceNamespacedConfigMap({ name: 'crud', namespace: ns, body: got });
      check(updated.data.a === '2', `replace returned ${JSON.stringify(updated.data)}`);
      check(updated.metadata.resourceVersion !== created.metadata.resourceVersion, 'resourceVersion unchanged by update');
      const list = await core.listNamespacedConfigMap({ namespace: ns, labelSelector: 'polyglot.rustkube.dev/crud=1' });
      check(list.items.length === 1 && list.items[0].metadata.name === 'crud', `label-selected list returned ${list.items.length}`);
      await core.deleteNamespacedConfigMap({ name: 'crud', namespace: ns });
      let code = null;
      try { await core.readNamespacedConfigMap({ name: 'crud', namespace: ns }); } catch (e) { [code] = httpError(e); }
      check(code === 404, `read after delete returned ${code}`);
      return { created_rv: created.metadata.resourceVersion, updated_rv: updated.metadata.resourceVersion, deleted: true };
    }],
    ['not_found_status', async () => {
      requireOwnedNamespace();
      try {
        await core.readNamespacedConfigMap({ name: 'rkpg-does-not-exist', namespace: ns });
      } catch (e) {
        const [httpCode, body] = parseErrorBody(e);
        const apiVersion = body?.apiVersion ?? null;
        const kind = body?.kind ?? null;
        const statusField = body?.status ?? null;
        const reason = body?.reason ?? null;
        const bodyCode = body?.code ?? null;
        check(
          httpCode === 404 && apiVersion === 'v1' && kind === 'Status' && statusField === 'Failure'
            && reason === 'NotFound' && Number.isInteger(bodyCode) && bodyCode === 404,
          `expected full 404 NotFound Status, got http=${httpCode} body=${JSON.stringify(body)}`
        );
        return { status: httpCode, apiVersion, kind, status_field: statusField, reason, code: bodyCode };
      }
      throw new StepFailed('read of a missing configmap succeeded');
    }],
    ['list_pagination', async () => {
      requireOwnedNamespace();
      for (let i = 0; i < 5; i++) {
        await core.createNamespacedConfigMap({ namespace: ns,
          body: { metadata: meta(`page-${i}`, { 'polyglot.rustkube.dev/page': '1' }), data: { i: String(i) } } });
      }
      const names = []; let pages = 0; let token;
      while (pages < MAX_LIST_PAGES) {
        const page = await core.listNamespacedConfigMap({ namespace: ns, labelSelector: 'polyglot.rustkube.dev/page=1', limit: 2,
          ...(token ? { _continue: token } : {}) });
        pages++;
        check(page.items.length <= 2, `page of ${page.items.length} items exceeds limit 2`);
        names.push(...page.items.map((i) => i.metadata.name));
        token = page.metadata?._continue;
        if (!token) break;
      }
      check(!token, `pagination hit page cap (${MAX_LIST_PAGES}) with non-empty continue token`);
      check(JSON.stringify(names.sort()) === JSON.stringify([0, 1, 2, 3, 4].map((i) => `page-${i}`)), `paginated names ${names}`);
      return { pages, items: names.length, terminated: true };
    }],
    ['watch_resume', async () => {
      requireOwnedNamespace();
      const sel = 'polyglot.rustkube.dev/watch=1';
      const rv0 = (await core.listNamespacedConfigMap({ namespace: ns, labelSelector: sel })).metadata.resourceVersion;
      const firstP = watchFor(rv0, sel, 'watched');
      await core.createNamespacedConfigMap({ namespace: ns,
        body: { metadata: meta('watched', { 'polyglot.rustkube.dev/watch': '1' }), data: { v: '1' } } });
      const first = await firstP;
      const rv1 = first.obj.metadata.resourceVersion;
      check(first.type === 'ADDED' && !!rv1, `first watch event ${first.type}`);
      await patch('watched', { data: { v: '2' } }, MERGE);
      const resumed = await watchFor(rv1, sel, 'watched');
      check(resumed.type === 'MODIFIED' && resumed.obj.data?.v === '2', `resumed watch from rv ${rv1} saw ${resumed.type}`);
      return { list_rv: rv0, first_event_type: first.type, resume_from_rv: rv1, resumed_event_type: resumed.type };
    }],
    ['patch_merge', async () => {
      requireOwnedNamespace();
      await core.createNamespacedConfigMap({ namespace: ns, body: { metadata: meta('patched'), data: { a: '1', b: '2' } } });
      const out = await patch('patched', { data: { b: null, c: '3' } }, MERGE);
      check(JSON.stringify(out.data) === '{"a":"1","c":"3"}', `merge patch result ${JSON.stringify(out.data)}`);
      return { content_type: MERGE, verified: true };
    }],
    ['patch_strategic', async () => {
      requireOwnedNamespace();
      const out = await patch('patched', { data: { a: null, d: '4' }, metadata: { labels: { smp: 'yes' } } }, STRATEGIC);
      check(JSON.stringify(out.data) === '{"c":"3","d":"4"}' && out.metadata.labels?.smp === 'yes',
        `strategic patch result ${JSON.stringify(out.data)}`);
      return { content_type: STRATEGIC, verified: true };
    }],
    ['patch_apply', async () => {
      requireOwnedNamespace();
      const body = { apiVersion: 'v1', kind: 'ConfigMap', metadata: { name: 'applied', namespace: ns }, data: { k: 'v1' } };
      await patch('applied', body, APPLY, { fieldManager: MANAGER, force: true });
      body.data = { k: 'v2' };
      const out = await patch('applied', body, APPLY, { fieldManager: MANAGER, force: true });
      check(out.data?.k === 'v2', `apply result ${JSON.stringify(out.data)}`);
      const mine = (out.metadata.managedFields || []).filter((m) => m.manager === MANAGER);
      check(mine.length > 0 && mine[0].operation === 'Apply', `managedFields ${JSON.stringify(out.metadata.managedFields)}`);
      return { content_type: APPLY, manager: MANAGER, operation: mine[0].operation };
    }],
    ['rbac_forbidden', async () => {
      requireOwnedNamespace();
      check(!!a.restrictedKubeconfig, 'orchestrator supplied no restricted kubeconfig');
      const rkc = new k8s.KubeConfig();
      rkc.loadFromFile(a.restrictedKubeconfig);
      const ssr = await rkc.makeApiClient(k8s.AuthenticationV1Api).createSelfSubjectReview({
        body: { apiVersion: 'authentication.k8s.io/v1', kind: 'SelfSubjectReview' },
      });
      const username = ssr?.status?.userInfo?.username ?? null;
      check(
        username === expectedRbacUser && username !== 'system:anonymous',
        `SelfSubjectReview returned user=${JSON.stringify(username)}, expected ${JSON.stringify(expectedRbacUser)}`
      );
      try {
        await rkc.makeApiClient(k8s.CoreV1Api).listNamespacedSecret({ namespace: ns });
      } catch (e) {
        const [code, body] = parseErrorBody(e);
        const reason = body?.reason ?? null;
        const msg = typeof body?.message === 'string' ? body.message : '';
        const namesUser = msg.includes(expectedRbacUser) && !msg.includes('system:anonymous');
        check(code === 403 && reason === 'Forbidden', `restricted list secrets returned ${code} ${reason}`);
        check(namesUser, `403 Forbidden message did not identify ${expectedRbacUser}: ${JSON.stringify(msg)}`);
        return { status: code, reason, authenticated: true, username, message_names_user: true };
      }
      throw new StepFailed('RBAC not enforced: restricted identity listed secrets');
    }],
    ['pod_logs', async () => {
      if (a.skipPodIo) throw new Skipped('--skip-pod-io');
      requireOwnedNamespace();
      await core.createNamespacedPod({ namespace: ns, body: { metadata: meta('io'), spec: { restartPolicy: 'Never',
        terminationGracePeriodSeconds: 0,
        containers: [{ name: 'c', image: a.podImage, command: ['sh', '-c', `echo ${logMarker}; exec sleep 3600`] }] } } });
      const deadline = Date.now() + a.podTimeout * 1000; let phase = null;
      while (Date.now() < deadline) {
        phase = (await core.readNamespacedPod({ name: 'io', namespace: ns })).status?.phase;
        if (phase === 'Running') break;
        await sleep(1000);
      }
      check(phase === 'Running', `pod phase ${phase} after ${a.podTimeout}s`);
      let text = '';
      for (let i = 0; i < 30; i++) {
        text = String(await core.readNamespacedPodLog({ name: 'io', namespace: ns, container: 'c' }));
        if (text.includes(logMarker)) return { marker_found: true };
        await sleep(1000);
      }
      throw new StepFailed(`log marker missing; got ${JSON.stringify(text.slice(-200))}`);
    }],
    ['pod_exec', async () => {
      if (a.skipPodIo) throw new Skipped('--skip-pod-io');
      requireOwnedNamespace();
      const out = new PassThrough(); const err = new PassThrough();
      let stdoutText = '';
      let stderrText = '';
      out.on('data', (d) => { stdoutText += d; });
      err.on('data', (d) => { stderrText += d; });
      const status = await new Promise((resolve, reject) => {
        let settled = false;
        let wsRef = null;
        const done = (fn, val) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            fn(val);
          }
        };
        const timer = setTimeout(() => {
          try { wsRef?.terminate?.(); } catch { /* ignore */ }
          done(reject, new StepFailed('exec timed out waiting for process exit'));
        }, 60000);
        new k8s.Exec(kc).exec(ns, 'io', 'c', ['sh', '-c', `echo ${execMarker}`], out, err, null, false,
          (st) => { done(resolve, st); })
          .then((ws) => {
            wsRef = ws;
            ws.on('error', (e) => done(reject, e));
            ws.on('close', () => { setTimeout(() => done(resolve, null), 100); });
          }, (e) => done(reject, e));
      });
      let exitCode = null;
      if (status && status.status === 'Success') {
        exitCode = 0;
      } else if (status && status.reason === 'NonZeroExitCode') {
        const cause = (status.details?.causes || []).find((c) => c.reason === 'ExitCode');
        exitCode = cause ? Number(cause.message) : 1;
      }
      check(
        status && status.status === 'Success' && exitCode === 0,
        `exec did not exit 0: status=${JSON.stringify(status)} exitCode=${exitCode} stdout=${JSON.stringify(stdoutText.slice(-200))} stderr=${JSON.stringify(stderrText.slice(-200))}`
      );
      check(
        stdoutText.includes(execMarker),
        `exec marker missing from stdout (stdout=${JSON.stringify(stdoutText.slice(-200))} stderr=${JSON.stringify(stderrText.slice(-200))})`
      );
      return { marker_found: true, exit_code: exitCode };
    }],
    ['namespace_delete', async () => {
      const uid = requireOwnedNamespace();
      const live = await core.readNamespace({ name: ns });
      check(live?.metadata?.uid === uid, `refusing to delete namespace ${ns}: live uid ${live?.metadata?.uid} != created uid ${uid}`);
      check(
        live?.metadata?.labels?.[RUN_LABEL] === a.runId,
        `refusing to delete namespace ${ns}: run label ${live?.metadata?.labels?.[RUN_LABEL]} != ${a.runId}`
      );
      await core.deleteNamespace({
        name: ns,
        body: { apiVersion: 'v1', kind: 'DeleteOptions', preconditions: { uid } },
      });
      return { namespace: ns, uid, accepted: true };
    }],
  ];

  for (const [name, fn] of steps) {
    const t0 = Date.now();
    const rec = { name, status: 'pass', detail: '', evidence: {} };
    try {
      rec.evidence = (await fn()) || {};
    } catch (e) {
      if (e instanceof Skipped) {
        rec.status = 'skipped'; rec.detail = e.message;
      } else {
        const [code, reason] = httpError(e);
        const pending = PENDING_CODES.has(code) || (code === 404 && ENDPOINT_404_STEPS.has(name) && reason !== 'NotFound');
        rec.status = pending ? 'pending' : 'fail';
        rec.detail = e instanceof StepFailed ? e.message : `${e?.name || 'Error'}: ${String(e?.message || e).slice(0, 800)}`;
        rec.evidence = { http_status: code, reason };
        if (!(e instanceof StepFailed) && code === null) rec.trace = String(e?.stack || '').slice(-1500);
        if (name === 'namespace_create') nsState.reason = code ? `HTTP ${code} ${reason}` : String(e?.message || e);
      }
    }
    rec.elapsed_ms = Date.now() - t0;
    result.steps.push(rec);
  }
  result.finished_at = now();
  fs.writeFileSync(a.resultOut, JSON.stringify(result, null, 2) + '\n');
  return result.steps.some((s) => s.status === 'fail') ? 1 : 0;
}

main().then((rc) => process.exit(rc), (e) => { console.error(e?.stack || e); process.exit(2); });
