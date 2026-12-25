"use strict";

// Static dashboard: data.json is baked by tools/dashboard/collect.py in the
// Pages deployment, so this page never calls the GitHub API itself.
const DATA_URL = import.meta.env.BASE_URL + "data.json";
const REFRESH_MS = 5 * 60 * 1000;

const STATUS = {
  success: ["pass", "Passed"],
  failure: ["fail", "Failed"],
  timed_out: ["fail", "Timed out"],
  startup_failure: ["fail", "Startup failure"],
  action_required: ["warn", "Action required"],
  cancelled: ["neutral", "Cancelled"],
  skipped: ["neutral", "Skipped"],
  neutral: ["neutral", "Neutral"],
  stale: ["neutral", "Stale"],
  in_progress: ["run", "Running"],
  queued: ["run", "Queued"],
  waiting: ["run", "Waiting"],
  requested: ["run", "Requested"],
  pending: ["run", "Pending"],
  incomplete: ["warn", "Incomplete"],
  stopped: ["warn", "Stopped"],
};

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "href") {
      if (typeof value === "string" && (/^https?:\/\//.test(value) || /^[a-z0-9_-]+\/$/.test(value))) node.href = value;
    } else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function statusOf(run) {
  if (!run) return ["neutral", "No runs"];
  if (run.status === "complete") return [run.pass === run.total ? "pass" : "warn", "Complete"];
  const key = run.status === "completed" ? run.conclusion || "neutral" : run.status || "queued";
  return STATUS[key] || ["neutral", key];
}

function pill(run) {
  const [tone, label] = statusOf(run);
  return el("span", { class: `pill ${tone}`, text: label });
}

function parseDate(value) {
  const d = value ? new Date(value) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
}

function duration(run) {
  const start = parseDate(run && run.created_at);
  if (!start) return "";
  const end = run.status === "completed" ? parseDate(run.updated_at) : new Date();
  if (!end) return "";
  const secs = Math.max(0, Math.round((end - start) / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m`;
  return `${Math.floor(mins / 60)}h ${mins % 60}m`;
}

function relative(value) {
  const d = parseDate(value);
  if (!d) return "unknown";
  const secs = Math.round((Date.now() - d.getTime()) / 1000);
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`;
  return `${Math.round(secs / 86400)}d ago`;
}

function shortSha(sha) {
  return typeof sha === "string" ? sha.slice(0, 7) : "";
}

function runTitle(run) {
  const [, label] = statusOf(run);
  const when = parseDate(run.created_at);
  return `#${run.run_number} ${label}${when ? ` · ${when.toISOString().slice(0, 16).replace("T", " ")} UTC` : ""}`;
}

function workflowCard(w) {
  const latest = w.latest;
  const head = el("div", { class: "card-head" },
    el("h2", { text: w.name }),
    pill(latest),
  );
  const meta = el("div", { class: "meta" });
  if (latest) {
    meta.append(
      el("a", { href: latest.html_url, text: `#${latest.run_number}` }),
      ` · ${latest.head_branch || "?"} @ ${shortSha(latest.head_sha)} · ${relative(latest.created_at)} · ${duration(latest)}`,
    );
    if (w.file === "bench-cargo-vs-forge.yml") {
      meta.append(" · ", el("a", { href: "bench/", text: "HTML report" }));
    }
  } else if (w.error) {
    meta.textContent = w.error;
  } else {
    meta.textContent = "No runs yet.";
  }

  const history = el("div", { class: "history" });
  for (const run of w.runs || []) {
    const [tone] = statusOf(run);
    history.append(el("a", {
      class: `dot ${tone}`,
      href: run.html_url,
      title: runTitle(run),
      "aria-label": `${w.name} ${runTitle(run)}`,
    }));
  }
  return el("article", { class: "panel card" }, head, meta, history);
}

function conformancePanel(c) {
  const section = document.getElementById("conformance");
  section.replaceChildren();
  if (!c) {
    section.hidden = false;
    section.append(
      el("h2", { text: "Conformance (upstream v1.38.0)" }),
      el("p", { class: "empty", text: "No published conformance status yet (the conformance-status branch is created by the first full run on main)." }),
    );
    return;
  }
  const shown = c.last_complete || c.latest;
  if (!shown) {
    section.hidden = false;
    section.append(el("h2", { text: "Conformance (upstream v1.38.0)" }), el("p", { class: "empty", text: "No complete run published yet." }));
    return;
  }
  const counts = shown.counts || {};
  const runLabel = c.last_complete ? "Last complete run" : "Latest run";
  const newerRun = c.last_complete && c.latest && c.latest.status !== "complete";
  const when = newerRun ? shown.date : relative(c.updated || shown.date);
  const countNodes = Object.entries(counts)
    .filter(([, n]) => n)
    .map(([name, n]) => el("span", {}, `${name} `, el("b", { text: String(n) })));
  section.hidden = false;
  section.append(
    el("h2", { text: `Conformance (upstream v1.38.0${shown.mode === "partial" ? ", partial" : ""})` }),
    el("div", { class: "score" },
      el("span", { class: "big", text: String(shown.pass ?? "?") }),
      el("span", { class: "of", text: `of ${shown.total ?? "?"} specs passed` }),
      pill(shown),
    ),
    el("div", { class: "counts" }, ...countNodes),
    el("p", { class: "meta" },
      shown.run_url ? el("a", { href: shown.run_url, text: runLabel }) : runLabel,
      ` · commit ${shortSha(shown.sha)} · ${when}`,
      shown.regressions ? ` · ${shown.regressions} regression(s)` : null,
    ),
  );
  if (newerRun) {
    section.append(el("p", { class: "meta" },
      c.latest.run_url ? el("a", { href: c.latest.run_url, text: "Latest run" }) : "Latest run",
      ` · commit ${shortSha(c.latest.sha)} · ${relative(c.updated)} · `,
      pill(c.latest),
    ));
  }
}

function evidencePanel(evidence) {
  const section = document.getElementById("raft-evidence");
  section.hidden = false;
  section.replaceChildren(el("h2", { text: "Raft and crash evidence" }));
  const suites = Object.entries(evidence?.suites || {});
  if (!suites.length) {
    section.append(el("p", { class: "empty", text: "No results published yet." }));
    return;
  }
  for (const [name, s] of suites) {
    const verdict = { status: "completed", conclusion: s.passed ? "success" : "failure" };
    section.append(el("article", { class: "suite" },
      el("div", { class: "card-head" }, el("h3", { text: s.title }), pill(verdict)),
      el("ul", {}, ...s.facts.map((text) => el("li", { text }))),
      ...s.limits.map((text) => el("p", { class: "meta", text: `Limit: ${text}` })),
      el("p", { class: "meta" },
        el("a", { href: s.run_url, text: "Run" }),
        " · ",
        el("a", { href: `https://github.com/VibeSWE/rustkube/blob/raft-evidence/reports/${name}.json`, text: "Full report" }),
        ` · commit ${shortSha(s.commit)} · ${relative(s.date)}`,
      ),
    ));
  }
}

function showError(message) {
  const box = document.getElementById("error");
  if (!document.getElementById("workflows").childElementCount) {
    document.getElementById("subtitle").textContent = "No workflow snapshot available.";
  }
  box.hidden = false;
  box.replaceChildren(el("strong", { text: "Cannot load dashboard data. " }), message);
}

function render(data) {
  document.getElementById("error").hidden = true;
  const repo = data.repo || "VibeSWE/rustkube";
  const repoLink = document.getElementById("repo-link");
  repoLink.href = `https://github.com/${repo}`;
  document.getElementById("subtitle").textContent =
    `Updated ${relative(data.generated_at)} · ${repo} · ${(data.workflows || []).length} workflows`;

  conformancePanel(data.conformance);
  evidencePanel(data.raft_evidence);

  const grid = document.getElementById("workflows");
  grid.replaceChildren(...(data.workflows || []).map(workflowCard));
}

const refresh = document.getElementById("refresh");
async function load() {
  if (refresh.disabled) return;
  refresh.disabled = true;
  try {
    const resp = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} for ${DATA_URL}`);
    render(await resp.json());
  } catch (err) {
    showError(String(err && err.message ? err.message : err));
  } finally {
    refresh.disabled = false;
  }
}

if (refresh) {
  refresh.addEventListener("click", load);
  setInterval(() => {
    if (document.visibilityState === "visible") load();
  }, REFRESH_MS);
  load();
}
