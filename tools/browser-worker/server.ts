import { readFileSync, statSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { join, normalize, dirname } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes, timingSafeEqual } from "node:crypto";

const HERE = dirname(Bun.main);

const STATE_DIR = process.env.RK_STATE_DIR || join(HERE, ".sandbox");
const UNK_DIST = process.env.RK_UNK_DIST || join(STATE_DIR, "unk/node_modules/unkernel/dist");
const ALPINE_EROFS = process.env.RK_ALPINE_EROFS || join(STATE_DIR, "alpine.erofs");
const GUEST_ASSETS = process.env.RK_GUEST_ASSETS_DIR || join(STATE_DIR, "guest-assets");
const CP_DIR = join(STATE_DIR, "cp-browser");
const KUBECONFIG = process.env.RK_KUBECONFIG || join(CP_DIR, "admin.kubeconfig");
const CA_CERT_PATH = process.env.RK_CA_CERT_PATH || join(CP_DIR, "pki/ca.crt");
const TS_API_KEY_FILE = process.env.RK_TS_API_KEY_FILE || "";
const WORKER_TOKEN_FILE = process.env.RK_WORKER_TOKEN_FILE || join(CP_DIR, "burst-worker.token");
const CP_BIND_HOST = process.env.RK_CP_BIND_HOST || "127.0.0.1";
const CP_SERVER_URL = process.env.RK_CP_URL || `https://${CP_BIND_HOST}:27443`;
const PORT = Number(process.env.PORT || "18795");

// Tailscale identity allowlist (Tailscale Serve injects `Tailscale-User-Login`).
const ALLOWED_USERS = new Set(
  (process.env.RK_ALLOWED_USERS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
);

let guestJoinPin = (process.env.RK_JOIN_PIN || randomBytes(3).toString("hex")).toUpperCase();

function loadWorkerToken(): string {
  try {
    if (existsSync(WORKER_TOKEN_FILE)) {
      return readFileSync(WORKER_TOKEN_FILE, "utf8").trim();
    }
  } catch {}
  return "";
}

function safeEq(a: string, b: string): boolean {
  if (!a || !b) return false;
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}

type AuthInfo = {
  authorized: boolean;
  isOwner: boolean;
  method: "tailscale-user" | "local-admin" | "invite-pin" | "none";
  user: string;
};

function checkAuth(req: Request, bodyPin?: string): AuthInfo {
  const tsLogin = (req.headers.get("tailscale-user-login") || "").trim();
  const tsLoginLower = tsLogin.toLowerCase();
  const xff = (req.headers.get("x-forwarded-for") || "").split(",")[0]?.trim() || "";
  const pin = (
    req.headers.get("x-join-pin") ||
    bodyPin ||
    new URL(req.url).searchParams.get("pin") ||
    ""
  )
    .trim()
    .toUpperCase();

  if (tsLoginLower && ALLOWED_USERS.has(tsLoginLower)) {
    return { authorized: true, isOwner: true, method: "tailscale-user", user: tsLogin };
  }
  if (!tsLogin && (!xff || xff === "127.0.0.1" || xff === "::1" || xff === CP_BIND_HOST)) {
    return { authorized: true, isOwner: true, method: "local-admin", user: "local-admin" };
  }
  if (pin && safeEq(pin, guestJoinPin)) {
    return {
      authorized: true,
      isOwner: false,
      method: "invite-pin",
      user: tsLogin || "guest-pin",
    };
  }
  return { authorized: false, isOwner: false, method: "none", user: tsLogin || xff || "anonymous" };
}

const COOP_HEADERS: Record<string, string> = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
};

function mimeType(path: string): string {
  if (path.endsWith(".html")) return "text/html; charset=utf-8";
  if (path.endsWith(".mjs") || path.endsWith(".js")) return "application/javascript; charset=utf-8";
  if (path.endsWith(".wasm")) return "application/wasm";
  if (path.endsWith(".json")) return "application/json; charset=utf-8";
  if (path.endsWith(".css")) return "text/css; charset=utf-8";
  return "application/octet-stream";
}

function serveFileWithRange(req: Request, filePath: string, cacheControl: string): Response {
  if (!existsSync(filePath)) {
    return new Response("Not Found", { status: 404, headers: COOP_HEADERS });
  }
  const st = statSync(filePath);
  const size = st.size;
  const type = mimeType(filePath);
  const baseHeaders: Record<string, string> = {
    ...COOP_HEADERS,
    "Content-Type": type,
    "Accept-Ranges": "bytes",
    "Cache-Control": cacheControl,
  };
  if (req.method === "HEAD") {
    return new Response(null, {
      status: 200,
      headers: { ...baseHeaders, "Content-Length": String(size) },
    });
  }
  const range = req.headers.get("range");
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
    if (!m) {
      return new Response("Invalid Range", {
        status: 416,
        headers: { ...baseHeaders, "Content-Range": `bytes */${size}` },
      });
    }
    const start = m[1] === "" ? 0 : Number(m[1]);
    const end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
    if (Number.isNaN(start) || Number.isNaN(end) || start > end || start >= size) {
      return new Response("Range Not Satisfiable", {
        status: 416,
        headers: { ...baseHeaders, "Content-Range": `bytes */${size}` },
      });
    }
    const slice = Bun.file(filePath).slice(start, end + 1);
    return new Response(slice, {
      status: 206,
      headers: {
        ...baseHeaders,
        "Content-Range": `bytes ${start}-${end}/${size}`,
        "Content-Length": String(end - start + 1),
      },
    });
  }
  return new Response(Bun.file(filePath), {
    status: 200,
    headers: { ...baseHeaders, "Content-Length": String(size) },
  });
}

async function runCmd(
  cmd: string[],
  stdinText?: string,
): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  const proc = Bun.spawn(cmd, {
    stdin: stdinText !== undefined ? new TextEncoder().encode(stdinText) : undefined,
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { ok: code === 0, stdout, stderr };
}

async function runKubectl(
  args: string[],
  stdinText?: string,
): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return runCmd(["kubectl", `--kubeconfig=${KUBECONFIG}`, ...args], stdinText);
}

// Mint a per-session, node-scoped, 2-hour X.509 client certificate via real K8s CSR
// so ZERO bootstrap tokens ever leave the control-plane host.
async function mintNodeKubeconfig(nodeName: string): Promise<{
  kubeconfig: string;
  expiresInSec: number;
}> {
  const expiresInSec = 7200;
  const td = mkdtempSync(join(tmpdir(), "rk-csr-"));
  const csrName = `browser-client-${nodeName}-${randomBytes(4).toString("hex")}`;
  try {
    const keyPath = join(td, "key.pem");
    const csrPath = join(td, "req.csr");
    const gen = await runCmd([
      "openssl",
      "ecparam",
      "-name",
      "prime256v1",
      "-genkey",
      "-noout",
      "-out",
      keyPath,
    ]);
    if (!gen.ok) throw new Error(`openssl ecparam failed: ${gen.stderr}`);

    const req = await runCmd([
      "openssl",
      "req",
      "-new",
      "-key",
      keyPath,
      "-subj",
      `/O=system:nodes/CN=system:node:${nodeName}`,
      "-out",
      csrPath,
    ]);
    if (!req.ok) throw new Error(`openssl req failed: ${req.stderr}`);

    const keyPem = readFileSync(keyPath, "utf8");
    const csrB64 = readFileSync(csrPath).toString("base64");

    const csrManifest = JSON.stringify({
      apiVersion: "certificates.k8s.io/v1",
      kind: "CertificateSigningRequest",
      metadata: { name: csrName },
      spec: {
        request: csrB64,
        signerName: "kubernetes.io/kube-apiserver-client-kubelet",
        expirationSeconds: expiresInSec,
        usages: ["digital signature", "client auth"],
      },
    });
    const created = await runKubectl(["apply", "-f", "-"], csrManifest);
    if (!created.ok) throw new Error(`CSR create failed: ${created.stderr}`);

    const approved = await runKubectl(["certificate", "approve", csrName]);
    if (!approved.ok) throw new Error(`CSR approve failed: ${approved.stderr}`);

    let certB64 = "";
    for (let i = 0; i < 25; i++) {
      const got = await runKubectl(["get", "csr", csrName, "-o", "jsonpath={.status.certificate}"]);
      if (got.ok && got.stdout.trim()) {
        certB64 = got.stdout.trim();
        break;
      }
      await Bun.sleep(150);
    }
    if (!certB64) throw new Error("Timed out waiting for issued node client certificate");

    const caB64 = readFileSync(CA_CERT_PATH).toString("base64");
    const keyB64 = Buffer.from(keyPem, "utf8").toString("base64");
    const kubeconfig = [
      "apiVersion: v1",
      "kind: Config",
      "clusters:",
      "- name: rustkube",
      "  cluster:",
      `    server: ${CP_SERVER_URL}`,
      `    certificate-authority-data: ${caB64}`,
      "users:",
      `- name: system:node:${nodeName}`,
      "  user:",
      `    client-certificate-data: ${certB64}`,
      `    client-key-data: ${keyB64}`,
      "contexts:",
      "- name: node",
      "  context:",
      "    cluster: rustkube",
      `    user: system:node:${nodeName}`,
      "current-context: node",
      "",
    ].join("\n");

    return { kubeconfig, expiresInSec };
  } finally {
    await runKubectl(["delete", "csr", csrName, "--ignore-not-found"]).catch(() => {});
    try {
      rmSync(td, { recursive: true, force: true });
    } catch {}
  }
}

async function mintEphemeralTailscaleKey(description: string): Promise<string> {
  if (!TS_API_KEY_FILE || !existsSync(TS_API_KEY_FILE)) {
    throw new Error("Set RK_TS_API_KEY_FILE to a readable Tailscale API key file");
  }
  const apiKey = readFileSync(TS_API_KEY_FILE, "utf8").trim();
  const res = await fetch("https://api.tailscale.com/api/v2/tailnet/-/keys", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      capabilities: {
        devices: {
          create: {
            reusable: false,
            ephemeral: true,
            preauthorized: true,
            tags: ["tag:unkernel-worker"],
          },
        },
      },
      expirySeconds: 3600,
      description,
    }),
  });
  if (!res.ok) {
    const txt = await res.text();
    throw new Error(`Tailscale key mint failed (${res.status}): ${txt}`);
  }
  const data = (await res.json()) as { key?: string };
  if (!data.key) throw new Error("Tailscale API returned no key");
  return data.key;
}

// --- Background auto-approver for ephemeral browser worker kubelet-serving CSRs ---
async function approveBrowserServingCsrs() {
  try {
    if (!existsSync(KUBECONFIG)) return;
    const res = await runKubectl(["get", "csr", "-o", "json"]);
    if (!res.ok) return;
    const list = JSON.parse(res.stdout) as { items?: any[] };
    for (const csr of list.items ?? []) {
      const name: string = csr?.metadata?.name ?? "";
      const signer: string = csr?.spec?.signerName ?? "";
      const username: string = csr?.spec?.username ?? "";
      const conds: any[] = csr?.status?.conditions ?? [];
      const alreadyDecided = conds.some((c) => c.type === "Approved" || c.type === "Denied");
      if (
        !alreadyDecided &&
        signer === "kubernetes.io/kubelet-serving" &&
        /^system:node:(ios|android|browser)-[a-z0-9-]+$/.test(username)
      ) {
        const appr = await runKubectl(["certificate", "approve", name]);
        if (appr.ok) {
          pushRepairEvent("APPROVE_CSR", `Auto-approved kubelet-serving CSR ${name} (${username})`);
        }
      }
    }
  } catch (e) {
    console.error("[csr-approver] error:", e);
  }
}
setInterval(approveBrowserServingCsrs, 1500);

// --- Live RustKube Watcher for Mobile-Only `phone-monitor` EndpointSlice ---
type WatchEvent = { ts: string; kind: string; msg: string };
type ReadyEndpoint = { ip: string; port: number; nodeName: string | null };
type MobileMonitorState = {
  updatedAt: string;
  ready: boolean;
  endpointIp: string | null;
  endpointPort: number;
  nodeName: string | null;
  readyEndpoints: ReadyEndpoint[];
  podName: string | null;
  podPhase: string;
  podReason: string;
  mobileNodes: Array<{ name: string; ready: boolean; ip: string; device: string; taints: string[] }>;
  watchLog: WatchEvent[];
};

const monitorState: MobileMonitorState = {
  updatedAt: "",
  ready: false,
  endpointIp: null,
  endpointPort: 30080,
  nodeName: null,
  readyEndpoints: [],
  podName: null,
  podPhase: "Unknown",
  podReason: "Initializing watch...",
  mobileNodes: [],
  watchLog: [],
};

let prevFingerprint = "";

function pushWatchEvent(kind: string, msg: string) {
  const ts = new Date().toISOString().slice(11, 19);
  monitorState.watchLog.unshift({ ts, kind, msg });
  if (monitorState.watchLog.length > 40) monitorState.watchLog.length = 40;
  console.log(`[rk-watch] [${kind}] ${msg}`);
}

async function pollMobileMonitorWatch() {
  try {
    if (!existsSync(KUBECONFIG)) return;
    const [nodesRes, podsRes, epsRes] = await Promise.all([
      runKubectl(["get", "nodes", "-l", "rustkube.io/platform=unkernel-browser", "-o", "json"]),
      runKubectl(["get", "pods", "-l", "app=phone-monitor", "-o", "json"]),
      runKubectl(["get", "endpointslices", "-l", "kubernetes.io/service-name=phone-monitor", "-o", "json"]),
    ]);

    const mobileNodes = nodesRes.ok
      ? ((JSON.parse(nodesRes.stdout).items ?? []) as any[]).map((n) => {
          const conds = n.status?.conditions ?? [];
          const ready = conds.find((c: any) => c.type === "Ready")?.status === "True";
          const ip =
            (n.status?.addresses ?? []).find((a: any) => a.type === "InternalIP")?.address ?? "";
          const taints = ((n.spec?.taints ?? []) as any[]).map(
            (t) => `${t.key}${t.value ? "=" + t.value : ""}:${t.effect}`,
          );
          return {
            name: String(n.metadata?.name ?? ""),
            ready,
            ip,
            device: String(n.metadata?.labels?.["rustkube.io/device"] ?? "browser"),
            taints,
          };
        })
      : [];

    const pods = podsRes.ok ? ((JSON.parse(podsRes.stdout).items ?? []) as any[]) : [];
    const activePod =
      pods.find((p) => p.status?.phase === "Running") ??
      pods.find((p) => p.status?.phase === "Pending") ??
      pods[0] ??
      null;

    let podPhase = "None";
    let podReason = "No phone-monitor pod scheduled";
    let podName: string | null = null;
    let podNode: string | null = null;
    if (activePod) {
      podName = activePod.metadata?.name ?? null;
      podNode = activePod.spec?.nodeName ?? null;
      podPhase = activePod.status?.phase ?? "Pending";
      const schedCond = (activePod.status?.conditions ?? []).find((c: any) => c.type === "PodScheduled");
      const readyCond = (activePod.status?.conditions ?? []).find((c: any) => c.type === "Ready");
      if (readyCond?.status === "True") {
        podReason = `Ready on ${podNode}`;
      } else if (schedCond?.status === "False") {
        podReason = schedCond.message || "Unschedulable (waiting for Ready mobile node)";
      } else {
        const cs = (activePod.status?.containerStatuses ?? [])[0];
        podReason =
          cs?.state?.waiting?.reason ||
          readyCond?.message ||
          `Pod ${podPhase} on ${podNode ?? "unassigned"}`;
      }
    }

    const readyEndpoints: ReadyEndpoint[] = [];
    if (epsRes.ok) {
      const slices = (JSON.parse(epsRes.stdout).items ?? []) as any[];
      for (const s of slices) {
        const portObj = (s.ports ?? [])[0];
        const port = portObj?.port ? Number(portObj.port) : 30080;
        for (const ep of s.endpoints ?? []) {
          const isReady = ep.conditions?.ready === true;
          const ip = (ep.addresses ?? [])[0];
          const epNode = ep.nodeName ?? podNode;
          const backingNode = mobileNodes.find((n) => n.name === epNode);
          if (isReady && ip && (!backingNode || backingNode.ready)) {
            readyEndpoints.push({ ip, port, nodeName: epNode ?? null });
          }
        }
      }
    }

    const primary = readyEndpoints[0] ?? null;
    const isReady = Boolean(primary);
    const fp = JSON.stringify({
      isReady,
      eps: readyEndpoints.map((e) => `${e.ip}:${e.port}`),
      podName,
      podPhase,
      nodes: mobileNodes.map((n) => `${n.name}:${n.ready ? "Ready" : "NotReady"}`),
    });

    if (fp !== prevFingerprint) {
      prevFingerprint = fp;
      const nodeSummary =
        mobileNodes.length === 0
          ? "no mobile nodes"
          : mobileNodes.map((n) => `${n.name}=${n.ready ? "Ready" : "NotReady"}`).join(", ");
      if (primary) {
        pushWatchEvent(
          "ENDPOINT_READY",
          `RustKube EndpointSlice READY -> http://${primary.ip}:${primary.port} (node=${primary.nodeName}, pod=${podName})`,
        );
      } else {
        pushWatchEvent(
          "WATCHING",
          `EndpointSlice 0 ready | pod=${podName ?? "none"} (${podPhase}: ${podReason}) | nodes: ${nodeSummary}`,
        );
      }
    }

    monitorState.updatedAt = new Date().toISOString();
    monitorState.ready = isReady;
    monitorState.endpointIp = primary?.ip ?? null;
    monitorState.endpointPort = primary?.port ?? 30080;
    monitorState.nodeName = primary?.nodeName ?? podNode;
    monitorState.readyEndpoints = readyEndpoints;
    monitorState.podName = podName;
    monitorState.podPhase = podPhase;
    monitorState.podReason = podReason;
    monitorState.mobileNodes = mobileNodes;
  } catch (e) {
    console.error("[rk-watch] error:", e);
  }
}
pollMobileMonitorWatch();
setInterval(pollMobileMonitorWatch, 1500);

// --- Auto-Repair & Stale-Node Reaper Controller (scoped strictly to unkernel-browser nodes) ---
const POD_EVICT_AFTER_NOTREADY_SEC = 15;
const POD_EVICT_AFTER_DISCONNECT_SEC = 5;
const NODE_REAP_AFTER_NOTREADY_SEC = 180;
const CSR_GC_AFTER_SEC = 600;
const FAILED_POD_GC_AFTER_SEC = 180;
const DISCONNECT_ANNO = "rustkube.io/browser-disconnected-at";

type RepairEvent = { ts: string; kind: string; msg: string };
const repairState = {
  enabled: true,
  lastRunAt: "",
  reapedNodes: 0,
  evictedPods: 0,
  uncordonedNodes: 0,
  cleanedCsrs: 0,
  log: [] as RepairEvent[],
  nodeTimers: {} as Record<
    string,
    { notReadySec: number; reapInSec: number | null; disconnectedAt: string | null }
  >,
};

function pushRepairEvent(kind: string, msg: string) {
  const ts = new Date().toISOString().slice(11, 19);
  repairState.log.unshift({ ts, kind, msg });
  if (repairState.log.length > 50) repairState.log.length = 50;
  console.log(`[auto-repair] [${kind}] ${msg}`);
}

function secondsSince(iso?: string | null): number {
  if (!iso) return 0;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return 0;
  return Math.max(0, Math.floor((Date.now() - ms) / 1000));
}

let repairRunning = false;
async function runAutoRepair(manual = false): Promise<{ actions: number }> {
  if (repairRunning || !existsSync(KUBECONFIG)) return { actions: 0 };
  if (!repairState.enabled && !manual) return { actions: 0 };
  repairRunning = true;
  let actions = 0;
  try {
    const [nodesRes, podsRes, csrRes] = await Promise.all([
      runKubectl(["get", "nodes", "-l", "rustkube.io/platform=unkernel-browser", "-o", "json"]),
      runKubectl(["get", "pods", "-A", "-o", "json"]),
      runKubectl(["get", "csr", "-o", "json"]),
    ]);

    const nodes = nodesRes.ok ? ((JSON.parse(nodesRes.stdout).items ?? []) as any[]) : [];
    const pods = podsRes.ok ? ((JSON.parse(podsRes.stdout).items ?? []) as any[]) : [];
    const csrs = csrRes.ok ? ((JSON.parse(csrRes.stdout).items ?? []) as any[]) : [];

    const nextTimers: typeof repairState.nodeTimers = {};

    for (const n of nodes) {
      const name: string = n.metadata?.name ?? "";
      if (!/^(ios|android|browser)-[a-z0-9-]+$/.test(name)) continue;
      const conds: any[] = n.status?.conditions ?? [];
      const readyCond = conds.find((c) => c.type === "Ready");
      const isReady = readyCond?.status === "True";
      const unschedulable = n.spec?.unschedulable === true;
      const disconnectedAt: string | null = n.metadata?.annotations?.[DISCONNECT_ANNO] ?? null;
      const nodePods = pods.filter((p) => p.spec?.nodeName === name);

      if (isReady) {
        nextTimers[name] = { notReadySec: 0, reapInSec: null, disconnectedAt };
        if (unschedulable && disconnectedAt) {
          await runKubectl(["uncordon", name]);
          await runKubectl(["annotate", "node", name, `${DISCONNECT_ANNO}-`]);
          repairState.uncordonedNodes++;
          actions++;
          pushRepairEvent("AUTO_UNCORDON", `Node ${name} recovered Ready -> uncordoned`);
        }

        for (const pod of nodePods) {
          const hasOwner = (pod.metadata?.ownerReferences ?? []).length > 0;
          const cs = (pod.status?.containerStatuses ?? [])[0];
          const waitReason: string = cs?.state?.waiting?.reason ?? "";
          const podAge = secondsSince(pod.metadata?.creationTimestamp);
          if (
            hasOwner &&
            podAge > 30 &&
            (waitReason === "CrashLoopBackOff" ||
              waitReason === "ImagePullBackOff" ||
              waitReason === "ErrImagePull")
          ) {
            const ns = pod.metadata?.namespace ?? "default";
            const pn = pod.metadata?.name;
            await runKubectl(["delete", "pod", pn, "-n", ns, "--force", "--grace-period=0"]);
            repairState.evictedPods++;
            actions++;
            pushRepairEvent("HEAL_POD", `Recycled unhealthy pod ${ns}/${pn} (${waitReason}) on ${name}`);
          }
        }
        continue;
      }

      const notReadySince = readyCond?.lastTransitionTime || n.metadata?.creationTimestamp;
      const notReadySec = secondsSince(notReadySince);
      const discSec = disconnectedAt ? secondsSince(disconnectedAt) : 0;
      const effectiveDeadSec = Math.max(notReadySec, discSec);
      const reapInSec = Math.max(0, NODE_REAP_AFTER_NOTREADY_SEC - effectiveDeadSec);
      nextTimers[name] = { notReadySec: effectiveDeadSec, reapInSec, disconnectedAt };

      if (effectiveDeadSec >= NODE_REAP_AFTER_NOTREADY_SEC || (manual && effectiveDeadSec >= 20)) {
        if (nodePods.length > 0) {
          await runKubectl([
            "delete",
            "pods",
            "-A",
            `--field-selector=spec.nodeName=${name}`,
            "--force",
            "--grace-period=0",
          ]);
          repairState.evictedPods += nodePods.length;
        }
        const del = await runKubectl(["delete", "node", name, "--ignore-not-found"]);
        if (del.ok) {
          repairState.reapedNodes++;
          actions++;
          pushRepairEvent(
            "REAP_STALE_NODE",
            `Reaped stale node ${name} (NotReady ${effectiveDeadSec}s, cleared ${nodePods.length} pod(s))`,
          );
          delete nextTimers[name];
        }
        continue;
      }

      const shouldEvictPods =
        manual ||
        notReadySec >= POD_EVICT_AFTER_NOTREADY_SEC ||
        (disconnectedAt !== null && discSec >= POD_EVICT_AFTER_DISCONNECT_SEC);
      if (shouldEvictPods && nodePods.length > 0) {
        for (const pod of nodePods) {
          const isTerminating = Boolean(pod.metadata?.deletionTimestamp);
          const hasOwner = (pod.metadata?.ownerReferences ?? []).length > 0;
          if (isTerminating || hasOwner) {
            const ns = pod.metadata?.namespace ?? "default";
            const pn = pod.metadata?.name;
            await runKubectl(["delete", "pod", pn, "-n", ns, "--force", "--grace-period=0"]);
            repairState.evictedPods++;
            actions++;
            pushRepairEvent(
              "EVICT_STUCK_POD",
              `Force-evicted ghost pod ${ns}/${pn} from dead node ${name} (${effectiveDeadSec}s) for fast failover`,
            );
          }
        }
      }
    }

    for (const pod of pods) {
      const pn: string = pod.metadata?.name ?? "";
      const ns: string = pod.metadata?.namespace ?? "default";
      const phase: string = pod.status?.phase ?? "";
      if (
        /^hello-(ios|android|browser)-/.test(pn) &&
        (phase === "Succeeded" || phase === "Failed") &&
        secondsSince(pod.metadata?.creationTimestamp) >= FAILED_POD_GC_AFTER_SEC
      ) {
        await runKubectl(["delete", "pod", pn, "-n", ns, "--ignore-not-found"]);
        actions++;
        pushRepairEvent("GC_POD", `Cleaned up finished test pod ${ns}/${pn}`);
      }
    }

    const csrMaxAge = manual ? 60 : CSR_GC_AFTER_SEC;
    for (const csr of csrs) {
      const name: string = csr.metadata?.name ?? "";
      const conds: any[] = csr.status?.conditions ?? [];
      const decided = conds.some((c) => c.type === "Approved" || c.type === "Denied");
      const age = secondsSince(csr.metadata?.creationTimestamp);
      if (decided && /^node-(csr|serving)-(ios|android|browser)-/.test(name) && age >= csrMaxAge) {
        const del = await runKubectl(["delete", "csr", name, "--ignore-not-found"]);
        if (del.ok) {
          repairState.cleanedCsrs++;
          actions++;
        }
      }
    }

    repairState.nodeTimers = nextTimers;
    repairState.lastRunAt = new Date().toISOString();
    if (actions > 0) pollMobileMonitorWatch();
  } catch (e) {
    console.error("[auto-repair] error:", e);
  } finally {
    repairRunning = false;
  }
  return { actions };
}
setTimeout(() => runAutoRepair(false), 1500);
setInterval(() => runAutoRepair(false), 3000);

// --- Fault-Tolerant Distributed Burst Compute Queue ---
type WorkloadKind = "pi" | "primes" | "sha256";
type WorkChunk = {
  id: number;
  start: number;
  end: number;
  seed: number;
  status: "queued" | "running" | "done";
  claimedBy: string | null;
  claimedPod: string | null;
  arch: string | null;
  leaseUntil: number;
  attempts: number;
  result: number;
  aux: number;
  proof: string;
  elapsedMs: number;
  completedAt: number;
};

type BatchJob = {
  id: string;
  workload: WorkloadKind;
  createdAt: number;
  completedAt: number | null;
  leaseMs: number;
  chunks: WorkChunk[];
  retriedCount: number;
  recentCompletions: Array<{
    ts: string;
    chunkId: number;
    node: string;
    arch: string;
    elapsedMs: number;
    result: number;
    proof: string;
  }>;
};

const batchJobs: BatchJob[] = [];
const MAX_JOBS = 10;
const CHUNK_LEASE_MS = 15_000;

function createBatchJob(workload: WorkloadKind, chunkCount: number, size: "fast" | "medium" | "heavy"): BatchJob {
  const count = Math.max(4, Math.min(100, Math.floor(chunkCount || 24)));
  const id = `job-${randomBytes(3).toString("hex")}`;
  const chunks: WorkChunk[] = [];

  const scale = size === "heavy" ? 3 : size === "medium" ? 2 : 1;
  const span =
    workload === "pi"
      ? 12_000 * scale
      : workload === "primes"
        ? 4_000 * scale
        : 25 * scale;

  for (let i = 0; i < count; i++) {
    const start = workload === "primes" ? 2 + i * span : i * span;
    const end = start + span - (workload === "primes" ? 1 : 0);
    chunks.push({
      id: i + 1,
      start,
      end,
      seed: 1000 + i * 7919,
      status: "queued",
      claimedBy: null,
      claimedPod: null,
      arch: null,
      leaseUntil: 0,
      attempts: 0,
      result: 0,
      aux: 0,
      proof: "",
      elapsedMs: 0,
      completedAt: 0,
    });
  }

  const job: BatchJob = {
    id,
    workload,
    createdAt: Date.now(),
    completedAt: null,
    leaseMs: CHUNK_LEASE_MS,
    chunks,
    retriedCount: 0,
    recentCompletions: [],
  };
  batchJobs.unshift(job);
  if (batchJobs.length > MAX_JOBS) batchJobs.length = MAX_JOBS;
  pushRepairEvent("BURST_JOB", `Submitted ${id}: ${workload} (${count} chunks, ${size})`);
  return job;
}

// Reap expired leases every 2s so if a mobile device locks mid-chunk, another device finishes it!
setInterval(() => {
  const now = Date.now();
  for (const job of batchJobs) {
    if (job.completedAt) continue;
    for (const c of job.chunks) {
      if (c.status === "running" && now > c.leaseUntil) {
        const lostNode = c.claimedBy || "unknown";
        c.status = "queued";
        c.claimedBy = null;
        c.claimedPod = null;
        c.leaseUntil = 0;
        job.retriedCount++;
        pushRepairEvent(
          "LEASE_FAILOVER",
          `Chunk #${c.id} of ${job.id} expired on ${lostNode} -> re-queued for failover`,
        );
      }
    }
  }
}, 2000);

function claimNextChunk(node: string, pod: string, arch: string): { job: BatchJob; chunk: WorkChunk } | null {
  const now = Date.now();
  for (const job of batchJobs) {
    if (job.completedAt) continue;
    for (const c of job.chunks) {
      if (c.status === "queued" || (c.status === "running" && now > c.leaseUntil)) {
        if (c.status === "running") {
          job.retriedCount++;
          pushRepairEvent(
            "LEASE_FAILOVER",
            `Node ${node} stole expired chunk #${c.id} (${job.id}) from ${c.claimedBy}`,
          );
        }
        c.status = "running";
        c.claimedBy = node;
        c.claimedPod = pod;
        c.arch = arch;
        c.attempts++;
        c.leaseUntil = now + job.leaseMs;
        return { job, chunk: c };
      }
    }
  }
  return null;
}

function summarizeJob(job: BatchJob) {
  let queued = 0;
  let running = 0;
  let done = 0;
  let sumResult = 0;
  let sumAux = 0;
  const byNode = new Map<
    string,
    { node: string; arch: string; completed: number; running: number; totalMs: number }
  >();

  for (const c of job.chunks) {
    if (c.status === "queued") queued++;
    else if (c.status === "running") {
      running++;
      if (c.claimedBy) {
        const cur = byNode.get(c.claimedBy) ?? {
          node: c.claimedBy,
          arch: c.arch || "aarch64",
          completed: 0,
          running: 0,
          totalMs: 0,
        };
        cur.running++;
        byNode.set(c.claimedBy, cur);
      }
    } else {
      done++;
      sumResult += c.result;
      sumAux += c.aux;
      if (c.claimedBy) {
        const cur = byNode.get(c.claimedBy) ?? {
          node: c.claimedBy,
          arch: c.arch || "aarch64",
          completed: 0,
          running: 0,
          totalMs: 0,
        };
        cur.completed++;
        cur.totalMs += c.elapsedMs;
        byNode.set(c.claimedBy, cur);
      }
    }
  }

  let summaryText = "Waiting for workers...";
  if (done > 0) {
    if (job.workload === "pi") {
      const piEst = sumAux > 0 ? (4.0 * sumResult) / sumAux : 0;
      summaryText = `π ≈ ${piEst.toFixed(6)} (${sumAux.toLocaleString()} darts across ${done} chunks)`;
    } else if (job.workload === "primes") {
      summaryText = `${sumResult.toLocaleString()} primes found across ${sumAux.toLocaleString()} integers`;
    } else {
      summaryText = `${sumResult.toLocaleString()} aarch64 SHA-256 chain hashes verified`;
    }
  }

  const elapsedSec = Math.max(0.1, ((job.completedAt ?? Date.now()) - job.createdAt) / 1000);
  const leaderboard = [...byNode.values()]
    .map((e) => ({
      node: e.node,
      arch: e.arch,
      completed: e.completed,
      running: e.running,
      avgMs: e.completed > 0 ? Math.round(e.totalMs / e.completed) : 0,
    }))
    .sort((a, b) => b.completed - a.completed || b.running - a.running);

  return {
    id: job.id,
    workload: job.workload,
    createdAt: new Date(job.createdAt).toISOString(),
    completedAt: job.completedAt ? new Date(job.completedAt).toISOString() : null,
    total: job.chunks.length,
    queued,
    running,
    done,
    pct: Math.round((done / job.chunks.length) * 100),
    retriedCount: job.retriedCount,
    chunksPerSec: Number((done / elapsedSec).toFixed(2)),
    elapsedSec: Number(elapsedSec.toFixed(1)),
    summaryText,
    leaderboard,
    recentCompletions: job.recentCompletions.slice(0, 12),
  };
}

function renderWaitingMonitorHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>Waiting for Mobile Compute Node — RustKube Watch</title>
  <style>
    :root { --bg:#070b12; --card:#101723; --border:#1e2a3d; --text:#e6edf3; --muted:#8b949e; --amber:#f59e0b; --blue:#38bdf8; }
    * { box-sizing: border-box; }
    body { margin:0; padding:20px 16px 40px; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",system-ui,sans-serif; max-width:760px; margin-inline:auto; line-height:1.45; }
    h1 { margin:0 0 4px; font-size:1.35rem; }
    .sub { margin:0 0 14px; color:var(--muted); font-size:0.88rem; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:14px 16px; margin-bottom:12px; }
    .pill { display:inline-flex; align-items:center; gap:7px; padding:5px 11px; border-radius:999px; font-size:0.78rem; font-weight:650; border:1px solid #78350f; background:#451a03; color:#fde68a; }
    .dot { width:8px; height:8px; border-radius:50%; background:currentColor; animation:pulse 1.5s infinite; }
    @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.35} }
    .row { display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }
    .kv { background:#0a0f18; border:1px solid var(--border); border-radius:10px; padding:10px 12px; margin-top:10px; font-size:0.86rem; }
    code { color:var(--blue); }
    pre { background:#06090f; border:1px solid var(--border); border-radius:10px; padding:10px; font-size:0.76rem; overflow-x:auto; max-height:260px; overflow-y:auto; white-space:pre-wrap; margin:8px 0 0; color:#cbd5e1; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
    a.btn { display:inline-block; text-decoration:none; background:#2563eb; color:#fff; font-weight:650; padding:10px 14px; border-radius:10px; font-size:0.9rem; margin-top:10px; }
  </style>
</head>
<body>
  <div class="row">
    <div>
      <h1>Mobile Compute Monitor — Offline</h1>
      <p class="sub">HTTP 503 &bull; Served <strong>only</strong> from a Ready mobile <code>unkernel.wasm</code> node (zero host fallback).</p>
    </div>
    <span class="pill"><span class="dot"></span>RUSTKUBE WATCHING</span>
  </div>
  <div class="card">
    <div style="font-size:0.85rem;color:var(--muted);margin-bottom:6px;">Live RustKube Control-Plane State</div>
    <div class="kv">
      <div><strong>Deployment:</strong> <code>default/phone-monitor</code> (<code>nodeSelector: rustkube.io/platform=unkernel-browser</code>)</div>
      <div style="margin-top:4px;"><strong>Pod:</strong> <span id="stPod">checking...</span></div>
      <div style="margin-top:4px;"><strong>EndpointSlice:</strong> <span id="stEps">0 ready endpoints</span></div>
      <div style="margin-top:4px;"><strong>Mobile Nodes:</strong> <span id="stNodes">checking...</span></div>
    </div>
    <a class="btn" href="/">Open Mobile Worker Join Page</a>
  </div>
  <div class="card">
    <div style="font-size:0.85rem;color:var(--muted);">RustKube Watch Transitions (auto-loads the instant a mobile node serves Ready)</div>
    <pre id="watchPre">Polling RustKube...</pre>
  </div>
  <script>
    async function tick() {
      try {
        const res = await fetch("/api/monitor-status", { cache: "no-store" });
        const d = await res.json();
        if (d.ready && d.endpointIp) { location.reload(); return; }
        document.getElementById("stPod").textContent = (d.podName || "none") + " (" + d.podPhase + " — " + d.podReason + ")";
        document.getElementById("stEps").textContent = "0 ready endpoints (watching)";
        document.getElementById("stNodes").textContent =
          d.mobileNodes && d.mobileNodes.length
            ? d.mobileNodes.map((n) => n.name + " [" + (n.ready ? "Ready" : "NotReady") + ", " + n.ip + "]").join(", ")
            : "none connected";
        document.getElementById("watchPre").textContent =
          (d.watchLog || []).map((e) => "[" + e.ts + "] [" + e.kind + "] " + e.msg).join("\\n") || "Waiting for events...";
      } catch (e) {}
    }
    tick();
    setInterval(tick, 1500);
  </script>
</body>
</html>`;
}

// --- Wisp v1 WebSocket TCP proxy with 20s keepalive pings ---
type WispStream = {
  id: number;
  socket: any | null;
  pendingWrites: Uint8Array[];
  rxCount: number;
  closed: boolean;
};

type WsData = {
  streams: Map<number, WispStream>;
};

const activeWispSockets = new Set<any>();
setInterval(() => {
  for (const ws of activeWispSockets) {
    try {
      ws.ping();
    } catch {
      activeWispSockets.delete(ws);
    }
  }
}, 20_000);

function wispPacket(type: number, id: number, payload?: Uint8Array): Uint8Array {
  const b = new Uint8Array(5 + (payload?.length ?? 0));
  b[0] = type;
  new DataView(b.buffer).setUint32(1, id, true);
  if (payload) b.set(payload, 5);
  return b;
}

function wispContinue(id: number, credit: number): Uint8Array {
  const p = new Uint8Array(4);
  new DataView(p.buffer).setUint32(0, credit, true);
  return wispPacket(3, id, p);
}

function wispClose(id: number, reason: number): Uint8Array {
  return wispPacket(4, id, new Uint8Array([reason]));
}

function closeWispStream(ws: any, streams: Map<number, WispStream>, id: number, reason?: number) {
  const st = streams.get(id);
  if (!st || st.closed) return;
  st.closed = true;
  streams.delete(id);
  try {
    st.socket?.end();
  } catch {}
  if (reason !== undefined) {
    try {
      ws.sendBinary(wispClose(id, reason));
    } catch {}
  }
}

const server = Bun.serve<WsData>({
  hostname: "127.0.0.1",
  port: PORT,
  async fetch(req, server) {
    const url = new URL(req.url);
    const p = url.pathname;

    if (p === "/wisp") {
      if (server.upgrade(req, { data: { streams: new Map() } })) {
        return undefined;
      }
      return new Response("WebSocket upgrade required", { status: 426, headers: COOP_HEADERS });
    }

    if (p === "/" || p === "/index.html") {
      return serveFileWithRange(req, join(HERE, "index.html"), "no-cache");
    }

    if (p === "/distro/alpine.erofs") {
      return serveFileWithRange(req, ALPINE_EROFS, "public, max-age=86400");
    }

    if (p.startsWith("/unk/")) {
      const rel = normalize(p.slice("/unk/".length)).replace(/^(\.\.\/)+/, "");
      const full = join(UNK_DIST, rel);
      if (!full.startsWith(UNK_DIST)) {
        return new Response("Forbidden", { status: 403, headers: COOP_HEADERS });
      }
      // Serve pre-compressed brotli/gzip unkernel.wasm (~3.6-5.0 MiB instead of 13.3 MiB!)
      if (rel === "unkernel.wasm" && req.method === "GET" && !req.headers.get("range")) {
        const ae = req.headers.get("accept-encoding") || "";
        const brPath = join(GUEST_ASSETS, "unkernel.wasm.br");
        const gzPath = join(GUEST_ASSETS, "unkernel.wasm.gz");
        if (ae.includes("br") && existsSync(brPath)) {
          return new Response(Bun.file(brPath), {
            status: 200,
            headers: {
              ...COOP_HEADERS,
              "Content-Type": "application/wasm",
              "Content-Encoding": "br",
              Vary: "Accept-Encoding",
              "Cache-Control": "public, max-age=86400",
              "Content-Length": String(statSync(brPath).size),
            },
          });
        }
        if (ae.includes("gzip") && existsSync(gzPath)) {
          return new Response(Bun.file(gzPath), {
            status: 200,
            headers: {
              ...COOP_HEADERS,
              "Content-Type": "application/wasm",
              "Content-Encoding": "gzip",
              Vary: "Accept-Encoding",
              "Cache-Control": "public, max-age=86400",
              "Content-Length": String(statSync(gzPath).size),
            },
          });
        }
      }
      return serveFileWithRange(req, full, "public, max-age=86400");
    }

    if (p.startsWith("/guest-assets/")) {
      const rel = normalize(p.slice("/guest-assets/".length)).replace(/^(\.\.\/)+/, "");
      const full = join(GUEST_ASSETS, rel);
      if (!full.startsWith(GUEST_ASSETS)) {
        return new Response("Forbidden", { status: 403, headers: COOP_HEADERS });
      }
      return serveFileWithRange(req, full, "public, max-age=3600");
    }

    // --- Burst Worker internal RPC routes (reached by guest pods via http://gateway.rk.local/...) ---
    if (p === "/gw/claim" && req.method === "GET") {
      const expected = loadWorkerToken();
      const got = (req.headers.get("x-worker-token") || url.searchParams.get("token") || "").trim();
      if (expected && !safeEq(got, expected)) {
        return new Response("Forbidden\n", { status: 403, headers: COOP_HEADERS });
      }
      const node = (url.searchParams.get("node") || "unknown").slice(0, 40);
      const pod = (url.searchParams.get("pod") || "worker").slice(0, 64);
      const arch = (url.searchParams.get("arch") || "aarch64").slice(0, 24);
      const claimed = claimNextChunk(node, pod, arch);
      if (!claimed) {
        return new Response("IDLE\n", {
          headers: { ...COOP_HEADERS, "Content-Type": "text/plain", "Cache-Control": "no-store" },
        });
      }
      const body = [
        `JOB_ID=${claimed.job.id}`,
        `CHUNK_ID=${claimed.chunk.id}`,
        `WORKLOAD=${claimed.job.workload}`,
        `START=${claimed.chunk.start}`,
        `END=${claimed.chunk.end}`,
        `SEED=${claimed.chunk.seed}`,
        "",
      ].join("\n");
      return new Response(body, {
        headers: { ...COOP_HEADERS, "Content-Type": "text/plain", "Cache-Control": "no-store" },
      });
    }

    if (p === "/gw/complete" && req.method === "GET") {
      const expected = loadWorkerToken();
      const got = (req.headers.get("x-worker-token") || url.searchParams.get("token") || "").trim();
      if (expected && !safeEq(got, expected)) {
        return new Response("Forbidden\n", { status: 403, headers: COOP_HEADERS });
      }
      const jobId = url.searchParams.get("job") || "";
      const chunkId = Number(url.searchParams.get("chunk") || "0");
      const node = (url.searchParams.get("node") || "unknown").slice(0, 40);
      const arch = (url.searchParams.get("arch") || "aarch64").slice(0, 24);
      const elapsedMs = Math.max(1, Number(url.searchParams.get("elapsed") || "1"));
      const result = Number(url.searchParams.get("result") || "0");
      const aux = Number(url.searchParams.get("aux") || "0");
      const proof = (url.searchParams.get("proof") || "").slice(0, 32);

      const job = batchJobs.find((j) => j.id === jobId);
      const chunk = job?.chunks.find((c) => c.id === chunkId);
      if (job && chunk && chunk.status !== "done") {
        chunk.status = "done";
        chunk.claimedBy = node;
        chunk.arch = arch;
        chunk.elapsedMs = elapsedMs;
        chunk.result = result;
        chunk.aux = aux;
        chunk.proof = proof;
        chunk.completedAt = Date.now();
        job.recentCompletions.unshift({
          ts: new Date().toISOString().slice(11, 19),
          chunkId,
          node,
          arch,
          elapsedMs,
          result,
          proof,
        });
        if (job.recentCompletions.length > 25) job.recentCompletions.length = 25;
        if (job.chunks.every((c) => c.status === "done")) {
          job.completedAt = Date.now();
          const s = summarizeJob(job);
          pushRepairEvent("BURST_DONE", `Completed ${job.id} (${s.total} chunks in ${s.elapsedSec}s): ${s.summaryText}`);
        }
      }
      return new Response("OK\n", {
        headers: { ...COOP_HEADERS, "Content-Type": "text/plain", "Cache-Control": "no-store" },
      });
    }

    // --- Identity & Guest PIN management ---
    if (p === "/api/whoami" && req.method === "GET") {
      const auth = checkAuth(req);
      return Response.json(
        {
          ...auth,
          guestPin: auth.isOwner ? guestJoinPin : null,
          allowedUsers: auth.isOwner ? [...ALLOWED_USERS] : [],
          hasOciCache: existsSync(join(GUEST_ASSETS, "alpine-oci-cache.tgz")),
        },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/api/pin" && req.method === "POST") {
      const auth = checkAuth(req);
      if (!auth.isOwner) {
        return Response.json({ error: "Owner auth required" }, { status: 403, headers: COOP_HEADERS });
      }
      guestJoinPin = randomBytes(3).toString("hex").toUpperCase();
      pushRepairEvent("PIN_ROTATE", `Owner (${auth.user}) rotated guest invite PIN`);
      return Response.json(
        { ok: true, guestPin: guestJoinPin },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    // --- Authenticated Join (mints short-lived per-node X.509 cert + ephemeral Tailscale key) ---
    if (p === "/api/join" && req.method === "POST") {
      try {
        const body = (await req.json().catch(() => ({}))) as {
          device?: string;
          nodeName?: string;
          pin?: string;
        };
        const auth = checkAuth(req, body.pin);
        if (!auth.authorized) {
          pushRepairEvent("AUTH_DENY", `Denied /api/join from ${auth.user}`);
          return Response.json(
            { error: "Unauthorized: sign in as an allowed Tailscale user or enter a valid Guest Invite PIN." },
            { status: 403, headers: COOP_HEADERS },
          );
        }

        const rawDev = (body.device ?? "browser").toLowerCase();
        const device = rawDev === "ios" || rawDev === "android" ? rawDev : "browser";
        const suffix = Math.random().toString(36).slice(2, 6);
        const requested = (body.nodeName ?? "").toLowerCase().replace(/[^a-z0-9-]/g, "");
        const nodeName =
          requested && /^(ios|android|browser)-[a-z0-9-]{2,20}$/.test(requested)
            ? requested
            : `${device}-${suffix}`;

        let rejoined = false;
        const existingNode = await runKubectl(["get", "node", nodeName, "-o", "json"]);
        if (existingNode.ok) {
          rejoined = true;
          await runKubectl(["uncordon", nodeName]);
          await runKubectl(["annotate", "node", nodeName, `${DISCONNECT_ANNO}-`]);
          const podsOnNode = await runKubectl([
            "get",
            "pods",
            "-A",
            `--field-selector=spec.nodeName=${nodeName}`,
            "-o",
            "json",
          ]);
          if (podsOnNode.ok) {
            for (const pod of (JSON.parse(podsOnNode.stdout).items ?? []) as any[]) {
              if (pod.metadata?.deletionTimestamp || (pod.metadata?.ownerReferences ?? []).length > 0) {
                await runKubectl([
                  "delete",
                  "pod",
                  pod.metadata.name,
                  "-n",
                  pod.metadata.namespace ?? "default",
                  "--force",
                  "--grace-period=0",
                ]);
              }
            }
          }
          pushRepairEvent("REJOIN_PREP", `Prepared persistent node ${nodeName} for fast rejoin`);
        }

        const caCert = readFileSync(CA_CERT_PATH, "utf8");
        const [{ kubeconfig: nodeKubeconfig, expiresInSec }, tailscaleAuthKey] = await Promise.all([
          mintNodeKubeconfig(nodeName),
          mintEphemeralTailscaleKey(`rustkube-browser-${nodeName}`),
        ]);

        pushRepairEvent(
          "MINT_CERT",
          `Issued ${expiresInSec}s node-scoped X.509 cert for ${nodeName} (auth=${auth.user}/${auth.method})`,
        );

        // Fast CSR approval burst right after join so serving cert is approved in ~100ms
        for (const delayMs of [1500, 3000, 5000, 8000]) {
          setTimeout(() => approveBrowserServingCsrs(), delayMs);
        }

        return Response.json(
          {
            nodeName,
            rejoined,
            device,
            serverUrl: CP_SERVER_URL,
            caCert,
            nodeKubeconfig,
            certExpiresInSec: expiresInSec,
            tailscaleAuthKey,
            hasOciCache: existsSync(join(GUEST_ASSETS, "alpine-oci-cache.tgz")),
            hasToolsSqfs: existsSync(join(GUEST_ASSETS, "rk-tools.sqfs")),
            taint: "ephemeral=mobile:NoSchedule",
          },
          { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
        );
      } catch (e: any) {
        return Response.json(
          { error: String(e?.message ?? e) },
          { status: 500, headers: COOP_HEADERS },
        );
      }
    }

    if (p === "/api/status" && req.method === "GET") {
      const targetNode = url.searchParams.get("node") ?? "";
      const [nodesRes, podsRes] = await Promise.all([
        runKubectl(["get", "nodes", "-o", "json"]),
        runKubectl(["get", "pods", "-A", "-o", "json"]),
      ]);
      const nodes = nodesRes.ok
        ? ((JSON.parse(nodesRes.stdout).items ?? []) as any[]).map((n) => {
            const conds = n.status?.conditions ?? [];
            const readyCond = conds.find((c: any) => c.type === "Ready");
            const ready = readyCond?.status === "True";
            const ip =
              (n.status?.addresses ?? []).find((a: any) => a.type === "InternalIP")?.address ?? "";
            const taints = ((n.spec?.taints ?? []) as any[]).map(
              (t) => `${t.key}${t.value ? "=" + t.value : ""}:${t.effect}`,
            );
            const timer = repairState.nodeTimers[n.metadata?.name ?? ""] ?? null;
            return {
              name: n.metadata?.name,
              ready,
              unschedulable: n.spec?.unschedulable === true,
              disconnectedAt: n.metadata?.annotations?.[DISCONNECT_ANNO] ?? null,
              notReadySec: timer?.notReadySec ?? 0,
              reapInSec: timer?.reapInSec ?? null,
              readyReason: readyCond?.reason ?? "",
              lastHeartbeat: readyCond?.lastHeartbeatTime ?? "",
              ip,
              podCidr: n.spec?.podCIDR ?? "",
              cpu: n.status?.capacity?.cpu ?? "",
              memory: n.status?.capacity?.memory ?? "",
              device: n.metadata?.labels?.["rustkube.io/device"] ?? "",
              platform: n.metadata?.labels?.["rustkube.io/platform"] ?? "",
              age: n.metadata?.creationTimestamp ?? "",
              taints,
            };
          })
        : [];
      const pods = podsRes.ok
        ? ((JSON.parse(podsRes.stdout).items ?? []) as any[]).map((pod) => ({
            namespace: pod.metadata?.namespace,
            name: pod.metadata?.name,
            node: pod.spec?.nodeName ?? "",
            phase: pod.status?.phase ?? "Pending",
            ip: pod.status?.podIP ?? "",
            ready:
              (pod.status?.containerStatuses ?? []).every((c: any) => c.ready) &&
              (pod.status?.containerStatuses ?? []).length > 0,
          }))
        : [];
      return Response.json(
        {
          ok: nodesRes.ok,
          nodes,
          pods,
          myNode: nodes.find((n) => n.name === targetNode) ?? null,
          myPods: targetNode ? pods.filter((x) => x.node === targetNode) : [],
          monitor: {
            ready: monitorState.ready,
            endpointIp: monitorState.endpointIp,
            endpointPort: monitorState.endpointPort,
            nodeName: monitorState.nodeName,
            podName: monitorState.podName,
            podPhase: monitorState.podPhase,
            podReason: monitorState.podReason,
          },
          autoRepair: {
            enabled: repairState.enabled,
            lastRunAt: repairState.lastRunAt,
            reapedNodes: repairState.reapedNodes,
            evictedPods: repairState.evictedPods,
            uncordonedNodes: repairState.uncordonedNodes,
            cleanedCsrs: repairState.cleanedCsrs,
            reapGraceSec: NODE_REAP_AFTER_NOTREADY_SEC,
            podEvictSec: POD_EVICT_AFTER_NOTREADY_SEC,
            log: repairState.log.slice(0, 20),
          },
          burst: {
            activeJob: batchJobs[0] ? summarizeJob(batchJobs[0]) : null,
            recentJobs: batchJobs.slice(0, 5).map(summarizeJob),
          },
        },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/api/jobs" && req.method === "GET") {
      return Response.json(
        {
          activeJob: batchJobs[0] ? summarizeJob(batchJobs[0]) : null,
          jobs: batchJobs.map(summarizeJob),
        },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/api/jobs" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as {
        workload?: string;
        chunks?: number;
        size?: string;
        pin?: string;
      };
      const auth = checkAuth(req, body.pin);
      if (!auth.authorized) {
        return Response.json({ error: "Unauthorized" }, { status: 403, headers: COOP_HEADERS });
      }
      const wl: WorkloadKind =
        body.workload === "primes" || body.workload === "sha256" ? body.workload : "pi";
      const size = body.size === "heavy" || body.size === "medium" ? body.size : "fast";
      const job = createBatchJob(wl, Number(body.chunks || 24), size);
      return Response.json(
        { ok: true, job: summarizeJob(job) },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/api/demo-pod" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { nodeName?: string; pin?: string };
      const auth = checkAuth(req, body.pin);
      if (!auth.authorized) {
        return Response.json({ error: "Unauthorized" }, { status: 403, headers: COOP_HEADERS });
      }
      const nodeName = (body.nodeName ?? "").toLowerCase();
      if (!/^(ios|android|browser)-[a-z0-9-]+$/.test(nodeName)) {
        return Response.json({ error: "invalid nodeName" }, { status: 400, headers: COOP_HEADERS });
      }
      const podName = `hello-${nodeName}-${Math.random().toString(36).slice(2, 5)}`;
      const manifest = JSON.stringify({
        apiVersion: "v1",
        kind: "Pod",
        metadata: { name: podName, namespace: "default" },
        spec: {
          nodeName,
          restartPolicy: "Never",
          tolerations: [
            { key: "ephemeral", operator: "Equal", value: "mobile", effect: "NoSchedule" },
          ],
          containers: [
            {
              name: "app",
              image: "docker.io/library/alpine:3.24",
              imagePullPolicy: "IfNotPresent",
              command: [
                "sh",
                "-c",
                `echo "=== RUNNING ON ${nodeName} ===" && uname -a && echo "Pod IP: $(ip -4 addr show eth0 | awk '/inet /{print $2}')" && echo "Time: $(date -u)" && sleep 120`,
              ],
            },
          ],
        },
      });
      const res = await runKubectl(["apply", "-f", "-"], manifest);
      return Response.json(
        { ok: res.ok, podName, stdout: res.stdout, stderr: res.stderr },
        { status: res.ok ? 200 : 500, headers: COOP_HEADERS },
      );
    }

    if (p === "/api/pod-logs" && req.method === "GET") {
      const pod = url.searchParams.get("pod") ?? "";
      if (!/^[a-z0-9-]+$/.test(pod)) {
        return Response.json({ error: "invalid pod" }, { status: 400, headers: COOP_HEADERS });
      }
      const res = await runKubectl(["logs", pod]);
      return Response.json(res, { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } });
    }

    if (p === "/api/monitor-status" && req.method === "GET") {
      return Response.json(
        {
          ...monitorState,
          directUrl:
            monitorState.ready && monitorState.endpointIp
              ? `http://${monitorState.endpointIp}:${monitorState.endpointPort}/`
              : null,
        },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/monitor") {
      return new Response(null, {
        status: 302,
        headers: { ...COOP_HEADERS, Location: "/monitor/" },
      });
    }

    if (p === "/monitor/" || p === "/monitor/metrics.json" || p === "/monitor/healthz") {
      const subPath = p === "/monitor/" ? "/" : p.slice("/monitor".length);
      if (!monitorState.ready || monitorState.readyEndpoints.length === 0) {
        if (subPath === "/metrics.json" || subPath === "/healthz") {
          return Response.json(
            { online: false, reason: "No Ready mobile EndpointSlice in RustKube", rustkube: monitorState },
            { status: 503, headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
          );
        }
        return new Response(renderWaitingMonitorHtml(), {
          status: 503,
          headers: { ...COOP_HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        });
      }

      // Try every Ready EndpointSlice endpoint in order for multi-device failover
      let lastErr = "unreachable";
      for (const ep of monitorState.readyEndpoints) {
        const upstreamUrl = `http://${ep.ip}:${ep.port}${subPath}`;
        try {
          const ctrl = new AbortController();
          const t = setTimeout(() => ctrl.abort(), 6000);
          const up = await fetch(upstreamUrl, { signal: ctrl.signal, headers: { Connection: "close" } });
          clearTimeout(t);
          const body = await up.arrayBuffer();
          const outHeaders: Record<string, string> = {
            ...COOP_HEADERS,
            "Content-Type": up.headers.get("content-type") || "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "X-RustKube-Endpoint": `${ep.ip}:${ep.port}`,
            "X-RustKube-Node": ep.nodeName ?? "",
          };
          const servedBy = up.headers.get("x-served-by");
          if (servedBy) outHeaders["X-Served-By"] = servedBy;
          return new Response(body, { status: up.status, headers: outHeaders });
        } catch (e: any) {
          lastErr = String(e?.message ?? e);
        }
      }

      if (subPath === "/metrics.json" || subPath === "/healthz") {
        return Response.json(
          { online: false, reason: `Mobile device unreachable (${lastErr})`, rustkube: monitorState },
          { status: 503, headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
        );
      }
      return new Response(renderWaitingMonitorHtml(), {
        status: 503,
        headers: { ...COOP_HEADERS, "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
      });
    }

    if (p === "/api/disconnect" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { nodeName?: string; pin?: string };
      const auth = checkAuth(req, body.pin);
      if (!auth.authorized) {
        return Response.json({ error: "Unauthorized" }, { status: 403, headers: COOP_HEADERS });
      }
      const nodeName = (body.nodeName ?? "").toLowerCase();
      if (/^(ios|android|browser)-[a-z0-9-]+$/.test(nodeName)) {
        const nowIso = new Date().toISOString();
        await runKubectl(["cordon", nodeName]);
        await runKubectl(["annotate", "node", nodeName, `${DISCONNECT_ANNO}=${nowIso}`, "--overwrite"]);
        pushRepairEvent(
          "DISCONNECT",
          `Tab disconnected (${nodeName}): cordoned & preserved identity for ${NODE_REAP_AFTER_NOTREADY_SEC}s`,
        );
      }
      return Response.json({ ok: true }, { headers: COOP_HEADERS });
    }

    if (p === "/api/repair" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { enabled?: boolean; pin?: string };
      const auth = checkAuth(req, body.pin);
      if (!auth.authorized) {
        return Response.json({ error: "Unauthorized" }, { status: 403, headers: COOP_HEADERS });
      }
      if (typeof body.enabled === "boolean") {
        repairState.enabled = body.enabled;
        pushRepairEvent("CONFIG", `Auto-Repair ${repairState.enabled ? "ENABLED" : "PAUSED"}`);
      }
      const res = typeof body.enabled === "boolean" ? { actions: 0 } : await runAutoRepair(true);
      return Response.json(
        { ok: true, enabled: repairState.enabled, actions: res.actions },
        { headers: { ...COOP_HEADERS, "Cache-Control": "no-store" } },
      );
    }

    if (p === "/api/leave" && req.method === "POST") {
      const body = (await req.json().catch(() => ({}))) as { nodeName?: string; pin?: string };
      const auth = checkAuth(req, body.pin);
      if (!auth.authorized) {
        return Response.json({ error: "Unauthorized" }, { status: 403, headers: COOP_HEADERS });
      }
      const nodeName = (body.nodeName ?? "").toLowerCase();
      if (/^(ios|android|browser)-[a-z0-9-]+$/.test(nodeName)) {
        await runKubectl([
          "delete",
          "pods",
          "-A",
          `--field-selector=spec.nodeName=${nodeName}`,
          "--force",
          "--grace-period=0",
        ]);
        await runKubectl(["delete", "node", nodeName, "--ignore-not-found"]);
        pushRepairEvent("LEAVE", `Drained and removed ephemeral node ${nodeName}`);
      }
      return Response.json({ ok: true }, { headers: COOP_HEADERS });
    }

    return new Response("Not Found", { status: 404, headers: COOP_HEADERS });
  },
  websocket: {
    open(ws) {
      activeWispSockets.add(ws);
      ws.sendBinary(wispContinue(0, 128));
    },
    message(ws, message) {
      const buf = message instanceof Uint8Array ? message : new Uint8Array(message as ArrayBuffer);
      if (buf.length < 5) return;
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      const type = buf[0];
      const id = dv.getUint32(1, true);
      const streams = ws.data.streams;

      if (type === 1) {
        if (buf.length < 8) {
          ws.sendBinary(wispClose(id, 65));
          return;
        }
        const streamType = buf[5];
        const port = dv.getUint16(6, true);
        const host = new TextDecoder().decode(buf.subarray(8));
        if (streamType !== 1) {
          ws.sendBinary(wispClose(id, 65));
          return;
        }
        const st: WispStream = { id, socket: null, pendingWrites: [], rxCount: 0, closed: false };
        streams.set(id, st);
        Bun.connect({
          hostname: host,
          port,
          socket: {
            open(sock) {
              if (st.closed) {
                sock.end();
                return;
              }
              st.socket = sock;
              for (const chunk of st.pendingWrites.splice(0)) sock.write(chunk);
            },
            data(_sock, data) {
              if (st.closed) return;
              const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
              for (let off = 0; off < bytes.length; off += 16384) {
                ws.sendBinary(wispPacket(2, id, bytes.subarray(off, off + 16384)));
              }
            },
            close() {
              closeWispStream(ws, streams, id, 2);
            },
            error() {
              closeWispStream(ws, streams, id, 3);
            },
            connectError() {
              closeWispStream(ws, streams, id, 68);
            },
          },
        }).catch(() => {
          closeWispStream(ws, streams, id, 68);
        });
      } else if (type === 2) {
        const st = streams.get(id);
        if (!st || st.closed) return;
        const payload = buf.subarray(5);
        if (st.socket) st.socket.write(payload);
        else st.pendingWrites.push(payload.slice());
        st.rxCount++;
        if (st.rxCount >= 32) {
          st.rxCount = 0;
          ws.sendBinary(wispContinue(id, 128));
        }
      } else if (type === 4) {
        closeWispStream(ws, streams, id);
      }
    },
    close(ws) {
      activeWispSockets.delete(ws);
      for (const id of [...ws.data.streams.keys()]) {
        closeWispStream(ws, ws.data.streams, id);
      }
    },
  },
});

console.log(
  `RustKube Browser Compute Gateway listening on http://127.0.0.1:${server.port} (allowed=${[...ALLOWED_USERS].join(",")}, ociCache=${existsSync(join(GUEST_ASSETS, "alpine-oci-cache.tgz"))})`,
);
